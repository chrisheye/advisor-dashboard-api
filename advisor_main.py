from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
import os
import logging
from sqlalchemy import create_engine, text, MetaData, Table, Column, String, JSON, Boolean, DateTime, UniqueConstraint
from psycopg2.extras import Json
from pwdlib import PasswordHash
import jwt
import json
import uuid
import secrets
import hashlib
from urllib.request import Request as UrlRequest, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from pydantic import EmailStr, Field
from datetime import date, datetime, timedelta, timezone
from fastapi import FastAPI, Header, HTTPException, Depends, Request, Response


DATABASE_URL = os.getenv("DATABASE_URL")
engine = create_engine(DATABASE_URL)
password_hash = PasswordHash.recommended()

metadata = MetaData()

client_sessions = Table(
    "client_sessions",
    metadata,
    Column("id", String, primary_key=True),
    Column("tool_name", String, nullable=False),
    Column("advisor_id", String, nullable=False),
    Column("company_id", String, nullable=False),
    Column("client_id", String, nullable=True),
    Column("response_payload", JSON, nullable=False),
    Column("score_payload", JSON, nullable=True),
    Column("summary_payload", JSON, nullable=True),
    Column("status", String, nullable=False),
    Column("created_at", String, nullable=False),
)

clients = Table(
    "clients",
    metadata,
    Column("id", String, primary_key=True),
    Column("company_id", String, nullable=False),
    Column("advisor_id", String, nullable=False),
    Column("invite_id", String, nullable=True, unique=True),
    Column("first_name", String, nullable=False),
    Column("last_name", String, nullable=False),
    Column("email", String, nullable=True),
    Column("client_access_enabled", Boolean, nullable=False, server_default="false"),
    Column("invitation_sent_at", DateTime(timezone=True), nullable=True),
    Column("first_login_at", DateTime(timezone=True), nullable=True),
    Column("is_active", Boolean, nullable=False, server_default="true"),
    Column("created_at", String, nullable=False),
)


advisors = Table(
    "advisors",
    metadata,
    Column("id", String, primary_key=True),
    Column("company_id", String, nullable=False),
    Column("email", String, nullable=False, unique=True),
    Column("password_hash", String, nullable=False),
    Column("role", String, nullable=False),
    Column("is_active", Boolean, nullable=False),
    Column("created_at", String, nullable=False),
)

# The token table is additive; existing client and assessment tables are unchanged.
auth_links = Table(
    "client_auth_links", metadata,
    Column("id", String, primary_key=True),
    Column("token_hash", String, nullable=False, unique=True),
    Column("purpose", String, nullable=False),  # invite or login
    Column("email", String, nullable=False),
    Column("first_name", String, nullable=True),
    Column("last_name", String, nullable=True),
    Column("company_id", String, nullable=False),
    Column("advisor_id", String, nullable=False),
    Column("client_id", String, nullable=True),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("consumed_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
)
# Server-side revocable client sessions. A token is never stored in plaintext.
client_login_sessions = Table(
    "client_login_sessions", metadata,
    Column("id", String, primary_key=True),
    Column("token_hash", String, nullable=False, unique=True),
    Column("client_id", String, nullable=False),
    Column("advisor_id", String, nullable=False),
    Column("company_id", String, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("last_seen_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("revoked_at", DateTime(timezone=True), nullable=True),
)
metadata.create_all(engine, tables=[advisors, auth_links, client_login_sessions])

# Transactional migration: existing registered clients retain access.
# The lock serializes migration across application workers.
with engine.begin() as conn:
    conn.execute(text("SELECT pg_advisory_xact_lock(hashtext('whealthchat-client-access-v1'))"))
    conn.execute(text("ALTER TABLE clients ALTER COLUMN email DROP NOT NULL"))
    conn.execute(text("ALTER TABLE clients ADD COLUMN IF NOT EXISTS client_access_enabled boolean"))
    conn.execute(text("UPDATE clients SET client_access_enabled = true WHERE client_access_enabled IS NULL"))
    conn.execute(text("ALTER TABLE clients ALTER COLUMN client_access_enabled SET DEFAULT false"))
    conn.execute(text("ALTER TABLE clients ALTER COLUMN client_access_enabled SET NOT NULL"))
    conn.execute(text("ALTER TABLE clients ADD COLUMN IF NOT EXISTS invitation_sent_at timestamptz"))
    conn.execute(text("ALTER TABLE clients ADD COLUMN IF NOT EXISTS first_login_at timestamptz"))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS advisor_client_profiles (
            client_id varchar PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
            profile jsonb NOT NULL DEFAULT '{}'::jsonb,
            updated_at timestamptz NOT NULL DEFAULT now()
        )
    """))

    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS advisor_client_meeting_notes (
            id varchar PRIMARY KEY,
            client_id varchar NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
            meeting_date date NOT NULL,
            notes text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        )
    """))
    conn.execute(text("CREATE INDEX IF NOT EXISTS advisor_meeting_notes_client_date_idx ON advisor_client_meeting_notes (client_id, meeting_date DESC, created_at DESC)"))


app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://app.whealthchat.ai",
        "https://demo.whealthchat.ai",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

JWT_SECRET = os.getenv("JWT_SECRET")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 60

if not JWT_SECRET:
    raise RuntimeError("JWT_SECRET environment variable is required")


class ClientSessionCreate(BaseModel):
    tool_name: str
    response_payload: dict
    score_payload: dict | None = None
    summary_payload: dict | None = None

    class Config:
        extra = "forbid"

class ClientCreate(BaseModel):
    invite_token: str
    first_name: str
    last_name: str
    email: str

class EmailClientInvite(BaseModel):
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(min_length=1, max_length=100)
    email: EmailStr

class AdvisorResendInvitation(BaseModel):
    client_id: str = Field(min_length=1, max_length=100)

class ClientLoginRequest(BaseModel):
    email: EmailStr

class ClientLinkVerify(BaseModel):
    token: str = Field(min_length=20, max_length=200)

class AdvisorLogin(BaseModel):
    email: str
    password: str

def get_current_advisor(request: Request):
    token = request.cookies.get("advisor_access_token")

    if not token:
        raise HTTPException(status_code=401, detail="Advisor session required")

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

    if payload.get("role") != "advisor":
        raise HTTPException(status_code=403, detail="Advisor access required")

    with engine.connect() as conn:
        advisor = conn.execute(
            text("""
                SELECT is_active
                FROM advisors
                WHERE id = :advisor_id
                  AND company_id = :company_id
            """),
            {
                "advisor_id": payload["sub"],
                "company_id": payload["company_id"]
            }
        ).fetchone()

    if not advisor or not advisor.is_active:
        raise HTTPException(
            status_code=403,
            detail="Account is inactive"
        )

    return {
        "advisor_id": payload["sub"],
        "company_id": payload["company_id"],
        "role": payload["role"]
    }
    
def create_client_invite_token(advisor_id: str, company_id: str):
    invite_id = str(uuid.uuid4())

    return jwt.encode(
        {
            "advisor_id": advisor_id,
            "company_id": company_id,
            "type": "client_invite",
            "invite_id": invite_id
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )

class ClientInviteAccess(BaseModel):
    invite_token: str


# --- ROUTES ---
 
# Legacy unverified invite endpoints are intentionally disabled in v2.
# Deploy the matching client/advisor frontend before activating this backend.
@app.post("/client-invite", status_code=410)
def legacy_client_invite_disabled():
    raise HTTPException(status_code=410, detail="Use /client-invitations")

# Every authenticated visit extends expiry by 30 days. Sessions remain valid
# indefinitely with regular activity, unless revoked or the client is deactivated.
CLIENT_IDLE_DAYS = 30
CLIENT_COOKIE_MAX_AGE = CLIENT_IDLE_DAYS * 24 * 60 * 60


def _client_session_cookie(response: Response, raw_token: str):
    response.set_cookie(
        "client_access_token", raw_token, httponly=True, secure=True,
        samesite="lax", max_age=CLIENT_COOKIE_MAX_AGE, path="/",
    )


def _create_client_session(response: Response, client_id: str, advisor_id: str, company_id: str):
    raw_token = secrets.token_urlsafe(48)
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        if not conn.execute(text("""
            SELECT id FROM clients WHERE id = :client_id
              AND advisor_id = :advisor_id AND company_id = :company_id
              AND is_active = true AND client_access_enabled = true FOR UPDATE
        """), {"client_id": client_id, "advisor_id": advisor_id, "company_id": company_id}).first():
            raise HTTPException(status_code=401, detail="Client access is inactive")
        conn.execute(client_login_sessions.insert().values(
            id=str(uuid.uuid4()),
            token_hash=hashlib.sha256(raw_token.encode()).hexdigest(),
            client_id=client_id, advisor_id=advisor_id, company_id=company_id,
            created_at=now, last_seen_at=now,
            expires_at=now + timedelta(days=CLIENT_IDLE_DAYS), revoked_at=None,
        ))
    _client_session_cookie(response, raw_token)


def get_current_client(request: Request, response: Response):
    raw_token = request.cookies.get("client_access_token")
    if not raw_token:
        raise HTTPException(status_code=401, detail="Client session required")

    now = datetime.now(timezone.utc)
    digest = hashlib.sha256(raw_token.encode()).hexdigest()
    with engine.begin() as conn:
        # Lock the row to serialize validation, renewal and logout.
        session = conn.execute(text("""
            SELECT s.client_id, s.advisor_id, s.company_id, c.is_active, c.client_access_enabled
              FROM client_login_sessions s
              JOIN clients c ON c.id = s.client_id
               AND c.advisor_id = s.advisor_id AND c.company_id = s.company_id
             WHERE s.token_hash = :digest AND s.revoked_at IS NULL
               AND s.expires_at > :now
             FOR UPDATE OF s
        """), {"digest": digest, "now": now}).mappings().first()
        if not session or not session["is_active"] or not session["client_access_enabled"]:
            raise HTTPException(status_code=401, detail="Client session expired or revoked")
        conn.execute(text("""
            UPDATE client_login_sessions
               SET last_seen_at = :now, expires_at = :expires_at
             WHERE token_hash = :digest
        """), {"now": now, "expires_at": now + timedelta(days=CLIENT_IDLE_DAYS),
               "digest": digest})

    # Refresh the browser cookie too; updating the DB alone is insufficient.
    _client_session_cookie(response, raw_token)
    return {"client_id": session["client_id"],
            "advisor_id": session["advisor_id"],
            "company_id": session["company_id"]}


@app.get("/")
def root():
    return {"message": "advisor backend is running"}

# Decision Style advisor content is server-side only. Keep other assessment types unchanged.
DECISION_STYLE_TOOL = "financial_decision_style_assessment"
DECISION_STYLE_ADVISOR_GUIDANCE = {'Intellectual engagement': {'advisor': 'The client enjoys intellectual challenges.',
                             'coaching': 'The client enjoys intellectual challenges. Use substantive '
                                         'comparisons and invite scrutiny of assumptions; check whether '
                                         'further analysis would actually change the decision.',
                             'avoid': 'Enjoying complex problems does not establish financial knowledge or '
                                      'ability. Assuming expertise may leave important misunderstandings '
                                      'unaddressed. Invite the client to examine the reasoning and check '
                                      'understanding of material assumptions and risks.',
                             'starter': 'Would you like to explore the assumptions behind these options?'},
 'Selective engagement with complexity': {'advisor': 'The client prefers to engage with complexity when it '
                                                     'serves a purpose.',
                                          'coaching': 'Establish the practical stakes before introducing '
                                                      'technical material. Explain which details affect the '
                                                      "client's decision and offer additional depth on "
                                                      'request.',
                                          'avoid': 'Adding technical detail without a clear purpose may '
                                                   'reduce engagement. Explain how each issue affects the '
                                                   'decision, and offer deeper analysis when it would help '
                                                   'the client evaluate the alternatives.',
                                          'starter': 'Here is why this decision matters. Which details would '
                                                     'be useful?'},
 'Keeping discussions engaging': {'advisor': 'The client reports losing interest in complex problems.',
                                  'coaching': 'Connect analysis to concrete client goals. Check engagement '
                                              'periodically and divide lengthy discussions into shorter '
                                              'sessions without omitting material risks.',
                                  'avoid': 'Lengthy, unfocused explanations may cause the client to '
                                           'disengage before important information has been considered. '
                                           'Connect each discussion to a specific goal, divide it into '
                                           'manageable stages and check understanding without omitting '
                                           'material risks.',
                                  'starter': 'What outcome matters most to you here?'},
 'Managing complexity': {'advisor': 'The client prefers to avoid complex problems.',
                         'coaching': 'Use a staged decision process and offer assistance with preparation. '
                                     'Confirm understanding of essential tradeoffs rather than assuming low '
                                     'financial ability.',
                         'avoid': 'Avoid interpreting reluctance to tackle complex problems as limited '
                                  'ability. Oversimplifying important tradeoffs may undermine informed '
                                  'choice. Structure the problem into manageable steps and offer support '
                                  'while retaining essential information.',
                         'starter': 'Could we work through this one decision at a time?'},
 'Information organization': {'advisor': 'The client does not endorse sensitivity to clutter.',
                              'coaching': 'Do not spend meeting time reorganizing material solely on the '
                                          'basis of this response. Maintain a clear agenda and verify that '
                                          'material information has been considered.',
                              'avoid': 'A lack of reported sensitivity to clutter does not mean poorly '
                                       'organized information is helpful. Disconnected details can still '
                                       'obscure important tradeoffs. Maintain a clear agenda and check that '
                                       'the client understands how the information relates to the decision.',
                              'starter': 'What format would be most useful?'},
 'Sensitivity to cognitive clutter': {'advisor': 'Cognitive clutter may interfere with the client’s '
                                                 'thinking.',
                                      'coaching': 'Organize materials by decision rather than document type. '
                                                  'Highlight the key tradeoffs first and make supporting '
                                                  'analysis available separately.',
                                      'avoid': 'Reducing intellectual depth simply to make information '
                                               'easier to process may deprive the client of useful detail. '
                                               'Remove irrelevant material, organize essential information '
                                               'around the decision and provide supporting analysis '
                                               'separately.',
                                      'starter': 'Let’s separate the essential issues from the background '
                                                 'details.'},
 'Comfort with complexity': {'advisor': 'The client does not endorse increasing worry with complexity.',
                             'coaching': 'Explore interdependencies directly without adding reassurance the '
                                         'client has not requested. Verify understanding and explicitly '
                                         'review material assumptions and safeguards.',
                             'avoid': 'Comfort with complexity does not establish immunity to anxiety in '
                                      'every situation. Avoid assuming that a high-stakes decision will feel '
                                      'easy. Check for specific concerns and discuss material risks and '
                                      'safeguards without unnecessary reassurance.',
                             'starter': 'Which part of this decision should we examine first?'},
 'Worry about mistakes': {'advisor': 'The client reports complexity-related worry about errors.',
                          'coaching': 'Ask which potential error worries the client most. Explain the actual '
                                      'consequences and available protections, then agree on a manageable '
                                      'decision sequence.',
                          'avoid': "Minimizing the client's concerns about making mistakes may undermine "
                                   'trust or increase reluctance to make important financial decisions. '
                                   'Acknowledge the uncertainty, explore the potential consequences of '
                                   'mistakes and explain what safeguards are available.',
                          'starter': 'Which potential mistake concerns you most?'},
 'Big-picture explanations': {'advisor': 'The client prefers contextual understanding.',
                              'coaching': 'Start meetings with the objective and a short map of the '
                                          'decision. Connect each calculation or document to that objective '
                                          'before expanding into detail.',
                              'avoid': 'Starting with disconnected calculations may make it difficult for '
                                       'the client to understand why the details matter. Establish the '
                                       'objective and overall decision first, then connect technical '
                                       "information to the client's goals.",
                              'starter': 'Here is the overall objective. Does that fit what you have in '
                                         'mind?'},
 'Step-by-step explanations': {'advisor': 'The client prefers sequential problem-solving.',
                               'coaching': 'Sequence interdependent decisions explicitly. Pause after each '
                                           'component to confirm understanding and explain how it affects '
                                           'subsequent choices.',
                               'avoid': 'Presenting interdependent issues all at once may make it harder for '
                                        'the client to follow the reasoning. Sequence the discussion, '
                                        'explain how each step affects the next and preserve a view of the '
                                        'overall decision.',
                               'starter': 'Shall we work through the first issue before moving to the next?'},
 'Independent examination': {'advisor': 'The client prefers independent examination of evidence.',
                             'coaching': 'Provide source assumptions, calculation methods and limitations '
                                         'before asking for a decision. Allow time for independent review '
                                         'and respond to substantive questions.',
                             'avoid': 'Offering conclusions without supporting evidence may weaken '
                                      'confidence in the recommendation. Provide the assumptions, methods '
                                      "and limitations behind the analysis, and allow time for the client's "
                                      'own review.',
                             'starter': 'Would you like to review the calculations together or '
                                        'independently?'},
 'Guided comparisons': {'advisor': 'The client prefers guided evaluation.',
                        'coaching': 'Present a consistent side-by-side comparison of viable options and '
                                    "material drawbacks. Confirm the client's priorities before recommending "
                                    'a course of action.',
                        'avoid': 'A preference for guided comparisons does not imply consent to delegate '
                                 "decisions. Making choices on the client's behalf may undermine autonomy. "
                                 'Compare alternatives fairly, explain your recommendation and confirm who '
                                 'retains decision authority.',
                        'starter': 'Would a comparison of the choices and their consequences help?'},
 'Choosing among alternatives': {'advisor': 'The client does not endorse difficulty choosing among '
                                            'alternatives.',
                                 'coaching': 'Allow the client to explore options without unnecessary '
                                             'narrowing. Check that the preferred option meets agreed '
                                             'criteria and that material disadvantages have been considered.',
                                 'avoid': 'Ease of choosing among alternatives does not establish that every '
                                          'choice is well considered. Avoid skipping evaluation of important '
                                          "drawbacks. Confirm that the preferred option meets the client's "
                                          'criteria and that material risks have been considered.',
                                 'starter': 'Which alternative best fits your priorities?'},
 'Difficulty choosing': {'advisor': 'The client reports difficulty selecting among viable alternatives.',
                         'coaching': "Establish the client's decision criteria before comparing "
                                     'alternatives. Remove unsuitable options with an explanation and '
                                     'explore the tradeoffs among the remaining choices without pressure.',
                         'avoid': 'Adding more viable alternatives without a clear purpose may intensify '
                                  'indecision, while pressure can encourage premature commitment. Agree on '
                                  'selection criteria, explain why unsuitable options can be excluded and '
                                  'compare the remaining tradeoffs.',
                         'starter': 'What are the two or three criteria that matter most?'},
 'Comfort with uncertainty': {'advisor': 'The client reports relatively little difficulty deciding under '
                                         'uncertainty.',
                              'coaching': 'Discuss uncertainty openly without unnecessary reassurance. Agree '
                                          'on material assumptions, acceptable downside scenarios and review '
                                          'triggers; do not equate uncertainty tolerance with willingness to '
                                          'accept investment losses.',
                              'avoid': 'Comfort making decisions under uncertainty is not the same as '
                                       'willingness or ability to absorb financial losses. Avoid treating '
                                       'this response as an investment risk profile. Assess financial '
                                       'capacity, risk preferences and the consequences of adverse outcomes '
                                       'separately.',
                              'starter': 'Which uncertain outcomes are most important to consider?'},
 'Difficulty with uncertainty': {'advisor': 'Uncertainty may interfere with the client’s decision-making.',
                                 'coaching': 'Identify the specific uncertainty impeding the decision. '
                                             'Compare a small set of plausible scenarios, explain what can '
                                             'be controlled and agree on what would justify moving forward.',
                                 'avoid': 'False precision or promises of certainty may create unrealistic '
                                          'expectations and damage trust when outcomes differ. Distinguish '
                                          'what can be estimated from what remains unknowable, and identify '
                                          'practical ways to manage the uncertainty.',
                                 'starter': 'What would you need to feel comfortable deciding despite '
                                            'uncertainty?'},
 'Contingency planning preference': {'advisor': 'The client does not endorse contingency planning as a '
                                                'source of comfort.',
                                     'coaching': 'Ask what actually helps the client manage uncertainty. '
                                                 'Cover material backup arrangements without turning the '
                                                 'meeting into an exhaustive scenario exercise.',
                                     'avoid': 'Omitting material contingencies may deprive the client of a '
                                              'useful basis for making a decision. Discuss realistic adverse '
                                              'outcomes, the resources available to respond and the '
                                              'circumstances that would trigger a change of plan.',
                                     'starter': 'Would a brief discussion of backup options be useful?'},
 'Contingency planning': {'advisor': 'Contingency planning may facilitate the client’s decisions.',
                          'coaching': 'Pair each material uncertainty with a feasible response and a trigger '
                                      'for reviewing the plan. Check that proposed contingencies are '
                                      'realistic and affordable.',
                          'avoid': 'Presenting every conceivable adverse scenario can obscure the most '
                                   'important risks and make planning harder. Focus on a few consequential '
                                   'and plausible outcomes, with specific response options and clear '
                                   'limitations.',
                          'starter': 'If things turn out differently, what could we do then?'},
 'Balancing action and delay': {'advisor': 'The client does not endorse prioritizing anticipated regret over '
                                           'delay.',
                                'coaching': 'Discuss costs and benefits of both action and inaction, '
                                            'including deadlines and reversibility. Confirm that the client '
                                            'has considered material downside risks before acting.',
                                'avoid': 'A willingness to consider the consequences of delay does not mean '
                                         'the client never hesitates. Avoid assuming readiness to act in '
                                         "every circumstance. Confirm the client's concerns and compare the "
                                         'actual costs of acting and waiting.',
                                'starter': 'What would happen if you decided now versus later?'},
 'Concern about regret': {'advisor': 'Anticipated regret may contribute to hesitation.',
                          'coaching': 'Explore the regret the client fears and quantify the consequences of '
                                      'delay when possible. Offer reversible steps and a mutually agreed '
                                      'review date rather than artificial urgency.',
                          'avoid': 'Using fear or artificial urgency may amplify anticipated regret and make '
                                   'thoughtful deliberation harder. Explain genuine deadlines and '
                                   'consequences of inaction without exaggeration, and help the client '
                                   'compare the risks of both choices.',
                          'starter': 'What might be the consequences of not making this decision?'},
 'Independent decision authority': {'advisor': 'The client prefers independent decision authority.',
                                    'coaching': 'Offer evidence and professional judgment as resources for '
                                                "the client's own decision. Ask permission before making "
                                                'recommendations and check that material risks are '
                                                'understood.',
                                    'avoid': 'A preference for independent decisions does not mean '
                                             'professional support is unwanted. Withholding useful guidance '
                                             'may leave the client without important information. Offer '
                                             'evidence and options while making clear that the final choice '
                                             'remains theirs.',
                                    'starter': 'What information would help you reach your own conclusion?'},
 'Advice with decision authority': {'advisor': 'The client values professional guidance while retaining '
                                               'authority.',
                                    'coaching': 'Give a clear, reasoned recommendation, explain alternatives '
                                                'and limitations, and invite the client to articulate their '
                                                'own conclusion without pressure.',
                                    'avoid': 'Presenting professional advice as an instruction may undermine '
                                             "the client's sense of control. Explain the reasons for the "
                                             'recommendation, invite questions and allow the client to reach '
                                             'an informed decision independently.',
                                    'starter': 'I can explain my recommendation and the alternatives; the '
                                               'choice remains yours.'},
 'Shared decisions': {'advisor': 'The client prefers shared decision-making.',
                      'coaching': 'With permission, involve the chosen participant and give each person '
                                  'space to express priorities. Clarify who has authority and how '
                                  'disagreements will be addressed.',
                      'avoid': 'Involving family or other trusted people without permission may compromise '
                               'privacy and autonomy. Confirm whom the client wants involved, what '
                               'information may be shared and how disagreements or final decisions will be '
                               'handled.',
                      'starter': 'Who would you like involved in this discussion?'},
 'Delegated decision authority': {'advisor': 'The client expresses comfort with delegated authority.',
                                  'coaching': 'Explore scope, informed consent, oversight and revocation '
                                              'with the client. Distinguish a preference for help from '
                                              'actual legal authority and avoid assuming diminished '
                                              'capacity.',
                                  'avoid': 'Willingness to have another person decide does not establish '
                                           "incapacity or legal authority to act. Confirm the client's "
                                           'wishes, scope of consent and applicable authority before '
                                           'arranging delegation; preserve opportunities for oversight and '
                                           'review.',
                                  'starter': 'What authority would you be comfortable delegating, and what '
                                             'safeguards would you want?'},
 'Independent reflection': {'advisor': 'The client does not endorse discussion as a way to clarify thinking.',
                            'coaching': 'Offer written materials and time for independent reflection. Ask '
                                        'how the client prefers to clarify questions rather than assuming a '
                                        'discussion is unwelcome.',
                            'avoid': 'A preference for reflecting independently does not mean the client '
                                     'rejects professional advice. Avoid forcing an immediate discussion or '
                                     'withdrawing support. Provide clear materials and time to consider '
                                     'them, with opportunities for questions later.',
                            'starter': 'Would you prefer some time to think this through independently?'},
 'Collaborative thinking': {'advisor': 'The client reports benefiting from collaborative thinking.',
                            'coaching': 'Use open-ended questions and reflective summaries to help the '
                                        'client articulate priorities. Invite the client to explain their '
                                        'reasoning before offering a recommendation.',
                            'avoid': 'A client who thinks more clearly through discussion may still want to '
                                     'make the final decision. Avoid interpreting a collaborative '
                                     'conversation as authorization to act. Invite reflection and explicitly '
                                     "confirm the client's choice and authority.",
                            'starter': 'Would it help to talk through your thinking together?'},
 'Exploring delegation': {'advisor': 'The client does not endorse this particular delegation arrangement; '
                                     'the reason is unclear.',
                          'coaching': "Clarify the reason for the response using the client's stated "
                                      'decision-authority preference. Explore boundaries and safeguards '
                                      'without inferring resistance to all delegation.',
                          'avoid': 'Disagreement with retaining control over certain decisions does not '
                                   'establish opposition to every form of delegation. Avoid assuming the '
                                   'direction of the preference. Clarify which tasks or decisions the client '
                                   'wants to retain, share or delegate.',
                          'starter': 'What would you want to manage yourself, and what might you want help '
                                     'with?'},
 'Delegating while retaining control': {'advisor': 'The client is open to delegating responsibilities while '
                                                   'retaining important authority.',
                                        'coaching': 'Explore practical tasks that can be delegated with '
                                                    'appropriate permissions and oversight. Document what '
                                                    "remains under the client's control and review the "
                                                    'arrangement periodically.',
                                        'avoid': 'Framing independence as handling every task alone may '
                                                 'discourage useful assistance. Separate routine management '
                                                 'from important decision authority and agree on task '
                                                 'boundaries, oversight and ways to revise the arrangement.',
                                        'starter': 'Which tasks could someone help with while you retain the '
                                                   'decisions that matter?'},
 'Direct recommendations': {'advisor': 'The client does not endorse discomfort with directive advice.',
                            'coaching': 'Offer a direct recommendation where appropriate, with its rationale '
                                        'and material tradeoffs. Confirm informed agreement; absence of '
                                        'discomfort is not permission to override the client.',
                            'avoid': 'Comfort receiving direct recommendations is not permission to pressure '
                                     'or override the client. Explain the reasoning, material alternatives '
                                     'and risks, and confirm voluntary agreement before implementation.',
                            'starter': 'Would you like me to explain my recommendation?'},
 'Sensitivity to directive advice': {'advisor': 'The client reports sensitivity to directive advice.',
                                     'coaching': 'Ask permission before offering advice, use options and '
                                                 'open questions, and distinguish professional '
                                                 "recommendations from requirements. Preserve the client's "
                                                 'ability to disagree.',
                                     'avoid': 'Unsolicited directives or framing one option as the only '
                                              'acceptable choice may provoke resistance and weaken trust. '
                                              'Ask permission to offer a recommendation, explain its '
                                              'rationale and leave room for questions and independent '
                                              'judgment.',
                                     'starter': 'Would you like to explore the choices before deciding what '
                                                'feels right for you?'},
 'Analytical decision-making': {'advisor': 'The client reports an analytical orientation.',
                                'coaching': 'Provide relevant evidence and assumptions, then check whether '
                                            'further analysis would change the decision. Agree on criteria '
                                            'for completing the research stage.',
                                'avoid': 'Analytically oriented clients may continue gathering information '
                                         'even when additional research is unlikely to improve the decision. '
                                         'Help the client distinguish between uncertainties that can be '
                                         'resolved through further analysis and those that must be managed '
                                         'through planning and flexibility.',
                                'starter': 'What evidence would help you evaluate these options?'},
 'Reliance on intuition': {'advisor': 'The client reports predominantly intuitive decision-making, a '
                                      'potential behavioral concern.',
                           'coaching': 'Treat predominant reliance on intuition as a potential coaching '
                                       "priority. Ask what evidence supports the client's instinct, compare "
                                       'costs, risks and alternatives, and encourage independent review '
                                       'before consequential or irreversible action.',
                           'avoid': 'Reinforcing predominant reliance on gut feelings may leave material '
                                    'costs, risks or alternatives unexplored; dismissing experience outright '
                                    "may damage trust. Acknowledge the client's intuition while requiring a "
                                    'structured comparison of evidence, potential consequences and viable '
                                    'alternatives before important commitments.',
                           'starter': 'What are your instincts telling you? Could we examine the costs, '
                                      'risks and benefits before deciding?'},
 'Combining analysis and intuition': {'advisor': 'The client combines analytical and intuitive approaches.',
                                      'coaching': "Invite the client's personal perspective, then explicitly "
                                                  'test it against relevant evidence and material risks. Do '
                                                  'not assume this self-reported balance ensures adequate '
                                                  'analysis.',
                                      'avoid': 'A self-reported blend of analysis and intuition does not '
                                               'establish that sufficient evidence has been considered. '
                                               'Avoid accepting a feeling of confidence as a substitute for '
                                               'evaluation. Check material assumptions, costs, risks and '
                                               'alternatives before commitment.',
                                      'starter': 'How does the evidence fit with your experience and '
                                                 'priorities?'},
 'Delaying decisions': {'advisor': 'The client reports a tendency to postpone decisions.',
                        'coaching': 'Explore whether uncertainty, emotion, missing information or practical '
                                    'barriers are driving delay. Establish the actual deadline and agree on '
                                    'a manageable step rather than pressuring commitment.',
                        'avoid': 'Shaming or pressuring a client who delays decisions may increase '
                                 'defensiveness without resolving the underlying barrier. Explore whether '
                                 'uncertainty, competing priorities or practical constraints are involved, '
                                 'explain genuine consequences of delay and agree on a manageable next step.',
                        'starter': 'What is making it difficult to address this decision now?'},
 'Concise reasoning': {'advisor': 'The client does not endorse a strong desire for detailed reasoning.',
                       'coaching': 'Offer a concise rationale with material risks and assumptions, then '
                                   'check understanding and offer supporting detail. Do not withhold '
                                   'necessary information.',
                       'avoid': 'A preference for concise reasoning does not justify withholding material '
                                'risks, assumptions or disclosures. Present the essential rationale clearly, '
                                'make supporting information available and confirm understanding before the '
                                'client decides.',
                       'starter': 'Would you prefer a brief explanation or more detail?'},
 'Understanding the rationale': {'advisor': 'The client values the rationale behind recommendations.',
                                 'coaching': 'Explain the key assumptions and evidence, distinguish facts '
                                             'from projections and show how meaningful changes would affect '
                                             'the recommendation.',
                                 'avoid': 'Unsupported conclusions may weaken confidence, while unnecessary '
                                          'technical clutter can obscure the rationale. Explain the '
                                          'assumptions and tradeoffs that actually drive the recommendation '
                                          'and offer additional detail as needed.',
                                 'starter': 'Let me explain the assumptions behind this recommendation.'},
 'Moving forward after decisions': {'advisor': 'The client does not endorse recurring post-decision doubt.',
                                    'coaching': 'Agree on a review schedule and meaningful triggers. Focus '
                                                'subsequent meetings on implementation unless circumstances '
                                                'or evidence have changed.',
                                    'avoid': 'Encouraging a client never to revisit a decision may '
                                             'discourage appropriate responses to changed circumstances. '
                                             'Agree on review criteria so the client can move forward '
                                             'confidently while remaining responsive to meaningful new '
                                             'information.',
                                    'starter': 'What changes would warrant revisiting this decision?'},
 'Post-decision doubt': {'advisor': 'The client reports recurring post-decision doubt.',
                         'coaching': "Document the client's rationale and agree on review triggers at the "
                                     'time of the decision. When doubts arise, ask whether new evidence has '
                                     'emerged before reopening the analysis.',
                         'avoid': 'Repeatedly reopening decisions without new information may reinforce '
                                  'doubt, but dismissing legitimate changes can also be harmful. Document '
                                  'the original rationale and distinguish changed circumstances or evidence '
                                  'from recurring uncertainty about a settled choice.',
                         'starter': 'Let’s record why we made this choice and what would justify revisiting '
                                    'it.'},
 'Putting decisions into practice': {'advisor': 'There may be a gap between decision and implementation.',
                                     'coaching': 'Identify the actual implementation barrier and agree on a '
                                                 'responsible person, feasible next step and follow-up date. '
                                                 'Avoid repeating analysis when the client has already '
                                                 'decided.',
                                     'avoid': 'The client may have unresolved concerns, practical obstacles '
                                              'or competing priorities that interfere with follow-through. '
                                              'Explore these possibilities before applying pressure to act. '
                                              'Additional analysis may not be helpful if the client has '
                                              'already reached a decision.',
                                     'starter': 'What could get in the way of taking the next step?'},
 'Timely follow-through': {'advisor': 'The client reports timely implementation.',
                           'coaching': "Use the client's readiness to act to establish concrete "
                                       'responsibilities and dates, while confirming that required checks '
                                       'and informed consent are complete.',
                           'avoid': 'Prompt implementation does not establish the quality of the underlying '
                                    'decision. Avoid treating speed as the goal. Confirm understanding, '
                                    'informed agreement and necessary safeguards before proceeding with '
                                    'consequential or difficult-to-reverse actions.',
                           'starter': 'What is the next step you want to take?'},
 'Intellectual depth with clarity': {'advisor': 'The client enjoys complexity while reporting sensitivity to '
                                                'cognitive clutter.',
                                     'coaching': 'Preserve analytical depth while removing clutter. '
                                                 'Structure the discussion around decision criteria and '
                                                 'provide detailed supporting material separately; confirm '
                                                 'what level of detail is useful.',
                                     'avoid': 'Reducing the amount or sophistication of financial '
                                              'information may frustrate a client who enjoys exploring '
                                              'complex issues. Instead, improve the organization of the '
                                              'information, eliminate irrelevant details and preserve '
                                              'opportunities for deeper analysis.',
                                     'starter': 'Let’s explore the substantive tradeoffs, organized around '
                                                'the key issues.'},
 'Managing uncertainty with contingency plans': {'advisor': 'Uncertainty may impede decisions; contingency '
                                                            'planning is a self-reported facilitating '
                                                            'strategy.',
                                                 'coaching': 'Ask which uncertain outcomes prevent '
                                                             'commitment. Develop a small number of '
                                                             'realistic contingencies with explicit '
                                                             'triggers, resources and limitations; check '
                                                             'whether they improve readiness to decide.',
                                                 'avoid': 'Promises of certainty may create unrealistic '
                                                          'expectations, while exhaustive scenario lists may '
                                                          'increase hesitation. Focus on a small number of '
                                                          'consequential uncertainties and develop realistic '
                                                          'contingency plans with explicit triggers and '
                                                          'resources.',
                                                 'starter': 'If things turn out differently, what options '
                                                            'would we have?'},
 'Autonomy through collaboration': {'advisor': 'The client benefits from collaboration but wants to remain '
                                               'in charge and is sensitive to directive advice.',
                                    'coaching': "Use reflective questions, invite the client's reasoning and "
                                                'ask permission before offering recommendations. Confirm '
                                                'that the final choice remains with the client.',
                                    'avoid': "A client's willingness to seek professional guidance does not "
                                             'necessarily indicate a willingness to relinquish control. '
                                             'Overly directive recommendations may provoke resistance, even '
                                             'when the recommendations are sound. Position yourself as a '
                                             'collaborative partner who helps the client evaluate '
                                             'alternatives while respecting their decision authority.',
                                    'starter': 'What do you think about these alternatives? I can help you '
                                               'evaluate them.'},
 'Delegation without loss of control': {'advisor': 'The client is open to practical assistance while '
                                                   'sensitive to perceived external direction.',
                                        'coaching': 'Frame assistance around preserving autonomy. Define '
                                                    'task boundaries, oversight, consent and review '
                                                    'arrangements rather than presenting delegation as '
                                                    'surrendering control.',
                                        'avoid': 'Presenting assistance as surrendering independence may '
                                                 'make the client reluctant to accept useful help. '
                                                 'Distinguish practical task delegation from decision '
                                                 'authority and agree on consent, oversight and review '
                                                 'arrangements that preserve meaningful control.',
                                        'starter': 'Which tasks could we take off your plate while you '
                                                   'retain control?'},
 'Anxiety, regret and hesitation': {'advisor': 'Emotional concerns and difficulty choosing may both '
                                               'contribute to hesitation.',
                                    'coaching': 'Explore the feared mistake and regret before adding more '
                                                'analysis. Establish criteria, compare the risks of action '
                                                'and inaction, and offer a manageable step without creating '
                                                'pressure.',
                                    'avoid': 'Adding alternatives or emphasizing possible regret to create '
                                             'urgency may compound anxiety and hesitation. Explore the '
                                             'feared consequences, establish decision criteria, compare the '
                                             'risks of action and delay, and identify a manageable next step '
                                             'without pressure.',
                                    'starter': 'What would make this choice feel manageable, and what '
                                               'happens if we delay it?'},
 'Thorough analysis and post-decision doubt': {'advisor': 'The client values analysis yet reports recurring '
                                                          'post-decision doubt.',
                                               'coaching': 'Summarize the decision rationale in writing and '
                                                           'agree on review criteria. When doubts arise, '
                                                           'distinguish a changed assumption from a desire '
                                                           'to repeat the same analysis.',
                                               'avoid': 'Repeatedly revisiting settled choices without '
                                                        'meaningful new information may reinforce '
                                                        'post-decision doubt rather than improve the plan. '
                                                        'Record the original reasoning and agree on specific '
                                                        'circumstances that warrant reconsideration, while '
                                                        'remaining receptive to genuine changes.',
                                               'starter': 'What new information would cause us to reconsider '
                                                          'this decision?'},
 'From decision to implementation': {'advisor': 'The principal difficulty may arise during implementation '
                                                'rather than deliberation.',
                                     'coaching': 'Confirm that the decision remains acceptable, then '
                                                 'identify the practical obstacle. Establish ownership, a '
                                                 'concrete next action and a follow-up date rather than '
                                                 'restarting deliberation.',
                                     'avoid': 'Assuming that delayed implementation reflects laziness or '
                                              'lack of motivation may misidentify the problem and damage '
                                              'trust. Confirm that the decision still stands, identify '
                                              'logistical or emotional barriers and agree on concrete '
                                              'responsibilities and a follow-up date.',
                                     'starter': 'What could help you take the next step?'}}

_DECISION_STYLE_CLIENT_FINDING_KEYS = (
    "type", "title", "client", "strategy", "id", "questions",
    "response_strength", "priority", "qualifying_questions",
)
_DECISION_STYLE_SCORE_KEYS = (
    "schema_version", "questionnaire_version", "interpretation_version",
    "personalization_principles", "research_note",
)


def _decision_style_client_finding(finding):
    if not isinstance(finding, dict):
        return {}
    return {key: finding[key] for key in _DECISION_STYLE_CLIENT_FINDING_KEYS if key in finding}


def _decision_style_client_payloads(score, summary):
    score = score if isinstance(score, dict) else {}
    summary = summary if isinstance(summary, dict) else {}
    client_score = {key: score[key] for key in _DECISION_STYLE_SCORE_KEYS if key in score}
    for key in ("findings", "combined_findings"):
        client_score[key] = [_decision_style_client_finding(f) for f in (score.get(key) or [])]
    client_summary = {
        "report_findings": [_decision_style_client_finding(f) for f in (summary.get("report_findings") or [])],
        "talking_points": summary.get("talking_points") or [],
    }
    return client_score, client_summary


def _decision_style_storage_payloads(score, summary):
    # Match the client-side interpretation to the server-side coaching library.
    # Ignore any advisor content supplied by the browser.
    if not isinstance(score, dict) or not isinstance(summary, dict):
        raise HTTPException(status_code=422, detail="Decision Style results required")
    for payload, key in ((score, "findings"), (score, "combined_findings"), (summary, "report_findings")):
        findings = payload.get(key)
        if not isinstance(findings, list) or any(
            not isinstance(f, dict) or not isinstance(f.get("title"), str)
            or f["title"] not in DECISION_STYLE_ADVISOR_GUIDANCE for f in findings
        ):
            raise HTTPException(status_code=422, detail="Invalid Decision Style findings")
    if not isinstance(summary.get("talking_points"), list):
        raise HTTPException(status_code=422, detail="Invalid Decision Style talking points")
    score, summary = _decision_style_client_payloads(score, summary)
    for findings in (score["findings"], score["combined_findings"], summary["report_findings"]):
        for finding in findings:
            finding.update(DECISION_STYLE_ADVISOR_GUIDANCE[finding["title"]])
    selected = summary["report_findings"]
    summary["advisor_talking_points"] = [
        {"title": f["title"], "tip": f["coaching"], "starter": f["starter"]} for f in selected
    ]
    summary["approaches_to_avoid"] = [f["avoid"] for f in selected]
    return score, summary


@app.post("/client-sessions")
def create_client_session(
    payload: ClientSessionCreate,
    current_client: dict = Depends(get_current_client)
):
    session_id = str(uuid.uuid4())
    score_payload = payload.score_payload
    summary_payload = payload.summary_payload
    if payload.tool_name == DECISION_STYLE_TOOL:
        score_payload, summary_payload = _decision_style_storage_payloads(score_payload, summary_payload)

    with engine.begin() as conn:
        if not conn.execute(text("""
            SELECT id FROM clients WHERE id = :client_id
              AND advisor_id = :advisor_id AND company_id = :company_id
              AND is_active = true AND client_access_enabled = true FOR UPDATE
        """), current_client).first():
            raise HTTPException(status_code=401, detail="Client access is inactive")
        conn.execute(text("""
            INSERT INTO client_sessions (
                id, tool_name, advisor_id, company_id, client_id,
                response_payload, score_payload, summary_payload,
                status, created_at
            ) VALUES (
                :id, :tool_name, :advisor_id, :company_id, :client_id,
                :response_payload, :score_payload, :summary_payload,
                :status, :created_at
            )
        """), {
            "id": session_id,
            "tool_name": payload.tool_name,
            "advisor_id": current_client["advisor_id"],
            "company_id": current_client["company_id"],
            "client_id": current_client["client_id"],
            "response_payload": Json(payload.response_payload),
            "score_payload": Json(score_payload) if score_payload is not None else None,
            "summary_payload": Json(summary_payload) if summary_payload is not None else None,
            "status": "completed",
            "created_at": datetime.utcnow().isoformat()
        })

    return {"ok": True, "id": session_id}



@app.get("/advisor-clients")
def get_advisor_clients(
    current_advisor: dict = Depends(get_current_advisor)
):
    company_id = current_advisor["company_id"]
    advisor_id = current_advisor["advisor_id"]

    query = """
        SELECT id, company_id, advisor_id, first_name, last_name, email, is_active, created_at,
               client_access_enabled, invitation_sent_at, first_login_at,
               CASE WHEN first_login_at IS NOT NULL THEN 'access_activated'
                    WHEN client_access_enabled AND invitation_sent_at IS NULL THEN 'access_activated'
                    WHEN client_access_enabled THEN 'invitation_sent'
                    ELSE 'not_invited' END AS invitation_status
        FROM clients
        WHERE company_id = :company_id
          AND advisor_id = :advisor_id
        ORDER BY last_name, first_name
    """

    params = {
        "company_id": company_id,
        "advisor_id": advisor_id
    }

    with engine.connect() as conn:
        result = conn.execute(text(query), params)
        rows = [dict(row._mapping) for row in result]

    return rows
    

@app.get("/client-sessions/me")
def get_client_sessions(
    current_client: dict = Depends(get_current_client)
):
    with engine.connect() as conn:
        rows = conn.execute(
            text("""
                SELECT *
                FROM client_sessions
                WHERE client_id = :client_id
                  AND advisor_id = :advisor_id
                  AND company_id = :company_id
                ORDER BY created_at DESC
            """),
            {
                "client_id": current_client["client_id"],
                "advisor_id": current_client["advisor_id"],
                "company_id": current_client["company_id"]
            }
        ).fetchall()

    sessions = [dict(row._mapping) for row in rows]
    for session in sessions:
        if session.get("tool_name") == DECISION_STYLE_TOOL:
            session["score_payload"], session["summary_payload"] = _decision_style_client_payloads(
                session.get("score_payload"), session.get("summary_payload")
            )
    return sessions


def _refresh_decision_style_avoidance(row):
    summary = row.get("summary_payload")
    score = row.get("score_payload")
    if isinstance(score, dict):
        for key in ("findings", "combined_findings"):
            for finding in score.get(key) or []:
                if isinstance(finding, dict) and isinstance(finding.get("title"), str):
                    guidance = DECISION_STYLE_ADVISOR_GUIDANCE.get(finding["title"])
                    if guidance:
                        finding["avoid"] = guidance["avoid"]
    if not isinstance(summary, dict):
        return
    findings = summary.get("report_findings")
    if not isinstance(findings, list):
        return
    refreshed = []
    for finding in findings:
        if not isinstance(finding, dict) or not isinstance(finding.get("title"), str):
            return
        guidance = DECISION_STYLE_ADVISOR_GUIDANCE.get(finding["title"])
        if not guidance:
            return
        refreshed.append(guidance["avoid"])
    for finding, avoid in zip(findings, refreshed):
        finding["avoid"] = avoid
    summary["approaches_to_avoid"] = refreshed


@app.get("/advisor-sessions")
def get_advisor_sessions(current_advisor: dict = Depends(get_current_advisor)):
    advisor_id = current_advisor["advisor_id"]
    company_id = current_advisor["company_id"]
    with engine.connect() as conn:
        result = conn.execute(text("""
            SELECT DISTINCT ON (cs.client_id, cs.tool_name)
                cs.id,
                cs.tool_name,
                cs.advisor_id,
                cs.company_id,
                cs.client_id,
                c.first_name,
                c.last_name,
                c.email,
                cs.response_payload,
                cs.score_payload,
                cs.summary_payload,
                cs.status,
                cs.created_at
            FROM client_sessions cs
            LEFT JOIN clients c
              ON cs.client_id = c.id
            WHERE cs.advisor_id = :advisor_id
              AND cs.company_id = :company_id
            ORDER BY cs.client_id, cs.tool_name, cs.created_at DESC
        """), {
            "advisor_id": advisor_id,
            "company_id": company_id
        })

        rows = [dict(row._mapping) for row in result]
        # Refresh only Decision Style avoidance guidance for existing reports.
        # The original client responses and saved database records stay unchanged.
        for row in rows:
            if row.get("tool_name") == DECISION_STYLE_TOOL:
                _refresh_decision_style_avoidance(row)
        return {"sessions": rows}


@app.post("/login")
def advisor_login(payload: AdvisorLogin, response: Response):
    with engine.connect() as conn:
        advisor = conn.execute(
            text("""
                SELECT id, company_id, email, password_hash, role, is_active
                FROM advisors
                WHERE email = :email
            """),
            {"email": payload.email}
        ).fetchone()

    if not advisor:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    advisor = dict(advisor._mapping)

    if not advisor["is_active"]:
        raise HTTPException(
            status_code=403,
            detail="Account is inactive"
        )

    if not password_hash.verify(payload.password, advisor["password_hash"]):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )
        
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)

    token = jwt.encode(
        {
            "sub": advisor["id"],
            "company_id": advisor["company_id"],
            "role": advisor["role"],
            "exp": expires_at
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )
    
    response.set_cookie(
    key="advisor_access_token",
    value=token,
    httponly=True,
    secure=True,
    samesite="lax",
    max_age=JWT_EXPIRE_MINUTES * 60
    )    

    return {
        "ok": True
    } 

@app.post("/clients", status_code=410)
def legacy_client_creation_disabled():
    raise HTTPException(status_code=410, detail="Use /client-auth/verify-link")

@app.post("/client-invite-access", status_code=410)
def legacy_invite_access_disabled():
    raise HTTPException(status_code=410, detail="Use /client-auth/verify-link")


# -----------------------------------------------------------------------------
# CLIENT EMAIL INVITATIONS AND PASSWORDLESS LOGIN (v2)
# Environment variables: RESEND_API_KEY, RESEND_FROM,
# CLIENT_APP_URL (the client bot's public HTTPS URL).
# Email links go to the CLIENT_APP_URL; its frontend must POST the token to
# /client-auth/verify-link and then remove it from the browser address bar.
# -----------------------------------------------------------------------------

INVITE_TTL_HOURS = 48
LOGIN_TTL_MINUTES = 15
CLIENT_APP_URL = os.getenv("CLIENT_APP_URL", "").strip()


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _new_link(purpose: str, email: str, company_id: str, advisor_id: str,
              first_name: str | None = None, last_name: str | None = None,
              client_id: str | None = None) -> str | None:
    raw = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    ttl = timedelta(hours=INVITE_TTL_HOURS) if purpose == "invite" else timedelta(minutes=LOGIN_TTL_MINUTES)
    with engine.begin() as conn:
        if client_id and not conn.execute(text("""
            SELECT id FROM clients WHERE id = :client_id AND advisor_id = :advisor_id
              AND company_id = :company_id AND is_active = true
              AND client_access_enabled = true AND lower(email) = :email FOR UPDATE
        """), {"client_id": client_id, "advisor_id": advisor_id,
                 "company_id": company_id, "email": _normalize_email(email)}).first():
            return None
        conn.execute(auth_links.insert().values(
            id=str(uuid.uuid4()),
            token_hash=hashlib.sha256(raw.encode()).hexdigest(),
            purpose=purpose, email=_normalize_email(email),
            company_id=company_id, advisor_id=advisor_id,
            first_name=first_name, last_name=last_name,
            client_id=client_id, created_at=now, expires_at=now + ttl,
            consumed_at=None,
        ))
    return raw


def _send_auth_email(email: str, token: str, purpose: str,
                     additional_tokens: list[str] | None = None,
                     account_labels: list[str] | None = None):
    api_key = os.getenv("RESEND_API_KEY", "").strip()
    sender = os.getenv("RESEND_FROM", "").strip()
    if not CLIENT_APP_URL.startswith("https://") or not api_key or not sender:
        raise HTTPException(status_code=503, detail="Email delivery is not configured")

    from urllib.parse import urlsplit, urlunsplit, parse_qsl
    parsed = urlsplit(CLIENT_APP_URL)
    params = dict(parse_qsl(parsed.query))
    params["auth_token"] = token
    link = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(params), ""))
    subject = "Your WhealthChat invitation" if purpose == "invite" else "Your WhealthChat sign-in link"
    verb = "Finish setting up your account" if purpose == "invite" else "Sign in to your account"
    ttl = "48 hours" if purpose == "invite" else "15 minutes"
    if purpose == "login" and additional_tokens:
        all_links = [link]
        for extra_token in additional_tokens:
            extra_params = dict(parse_qsl(parsed.query))
            extra_params["auth_token"] = extra_token
            all_links.append(urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                         urlencode(extra_params), "")))
        # Identify multiple client profiles by advisor and creation date instead
        # of anonymous "Account 1 / Account 2" labels.
        numbered_links = "\n\n".join(
            f"{(account_labels[i] if account_labels and i < len(account_labels) else f'Account {i + 1}')}: {item}"
            for i, item in enumerate(all_links)
        )
        body = ("Your email address is associated with multiple WhealthChat client accounts. "
                "Choose the link for the account you want to access:\n\n"
                f"{numbered_links}\n\nEach link expires in {ttl} and works only once. "
                "If you did not request this, you can ignore this message.\n")
    else:
        body = (f"{verb} using this secure, one-time link:\n\n{link}\n\n"
                f"This link expires in {ttl}. If you did not request it, you can ignore this message.\n")
    request_body = json.dumps({
        "from": sender,
        "to": [email],
        "subject": subject,
        "text": body,
    }).encode("utf-8")
    request = UrlRequest(
        "https://api.resend.com/emails",
        data=request_body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "WhealthChat-Auth/2.1",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as result:
            if result.status not in (200, 201, 202):
                raise HTTPException(status_code=503, detail="Unable to send email")
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        # Do not log the access token, sign-in URL, or API key.
        logging.error("Resend email delivery failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Unable to send email") from exc


def _set_client_cookie(response: Response, client_id: str, advisor_id: str, company_id: str):
    _create_client_session(response, client_id, advisor_id, company_id)


class AdvisorAddClient(BaseModel):
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(default="", max_length=100)
    email: EmailStr | None = None
    send_invitation: bool = False


class AdvisorInviteClient(BaseModel):
    client_id: str = Field(min_length=1, max_length=100)
    email: EmailStr | None = None


def _client_email_lock(conn, advisor, email):
    conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {
        "key": "client:" + advisor["company_id"] + ":" + advisor["advisor_id"] + ":" + email
    })


def _find_email_client(conn, advisor, email):
    return conn.execute(text("""
        SELECT id, is_active FROM clients WHERE lower(email) = :email
          AND company_id = :company_id AND advisor_id = :advisor_id
        ORDER BY created_at LIMIT 1
    """), {**advisor, "email": email}).mappings().first()


def _add_advisor_client(payload, advisor, reuse_existing=False):
    first = payload.first_name.strip()
    last = payload.last_name.strip()
    email = _normalize_email(str(payload.email)) if payload.email else None
    if not first:
        raise HTTPException(status_code=422, detail="Client name is required")
    if getattr(payload, "send_invitation", False) and not email:
        raise HTTPException(status_code=422, detail="Email is required to send an invitation")
    with engine.begin() as conn:
        if email:
            _client_email_lock(conn, advisor, email)
            existing = _find_email_client(conn, advisor, email)
            if existing:
                if reuse_existing and existing["is_active"]:
                    return existing["id"]
                raise HTTPException(status_code=409, detail="A client with this email already exists")
        client_id = str(uuid.uuid4())
        conn.execute(clients.insert().values(id=client_id,
            company_id=advisor["company_id"], advisor_id=advisor["advisor_id"],
            first_name=first, last_name=last, email=email, is_active=True,
            client_access_enabled=False, created_at=datetime.now(timezone.utc).isoformat()))
    return client_id


def _invite_existing_client(client_id, advisor, supplied_email=None):
    # Serialize invitations for a single client, and keep email identity stable.
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
                     {"key": "invite-client:" + client_id})
        client = conn.execute(text("""
            SELECT id, email, client_access_enabled, first_login_at, invitation_sent_at
              FROM clients WHERE id = :client_id AND advisor_id = :advisor_id
                AND company_id = :company_id AND is_active = true
        """), {**advisor, "client_id": client_id}).mappings().first()
        if not client:
            raise HTTPException(status_code=404, detail="Client not found")
        email = _normalize_email(str(supplied_email)) if supplied_email else client["email"]
        if not email:
            raise HTTPException(status_code=422, detail="Email is required to invite this client")
        if client["email"] and email != _normalize_email(client["email"]):
            raise HTTPException(status_code=409, detail="Changing an existing client email is not supported here")
        _client_email_lock(conn, advisor, email)
        duplicate = conn.execute(text("""
            SELECT 1 FROM clients WHERE lower(email) = :email AND id <> :client_id
              AND company_id = :company_id AND advisor_id = :advisor_id LIMIT 1
        """), {**advisor, "email": email, "client_id": client_id}).first()
        if duplicate:
            raise HTTPException(status_code=409, detail="Another client already uses this email")
        now = datetime.now(timezone.utc)
        if client["invitation_sent_at"] and client["invitation_sent_at"] > now - timedelta(seconds=60):
            raise HTTPException(status_code=429, detail="An invitation was sent recently. Please wait a minute.")
        recent = conn.execute(text("""
            SELECT 1 FROM client_auth_links WHERE client_id = :client_id
              AND created_at > :cutoff LIMIT 1
        """), {"client_id": client_id, "cutoff": now - timedelta(seconds=60)}).first()
        if recent:
            raise HTTPException(status_code=429, detail="A link was sent recently. Please wait a minute.")
        # Store the token and authorization in the same transaction. Failed email
        # delivery rolls back both. A verification request waits for commit.
        purpose = "login" if client["first_login_at"] or (client["client_access_enabled"] and not client["invitation_sent_at"]) else "invite"
        raw = secrets.token_urlsafe(32)
        ttl = timedelta(hours=INVITE_TTL_HOURS) if purpose == "invite" else timedelta(minutes=LOGIN_TTL_MINUTES)
        conn.execute(auth_links.insert().values(id=str(uuid.uuid4()),
            token_hash=hashlib.sha256(raw.encode()).hexdigest(), purpose=purpose,
            email=email, company_id=advisor["company_id"], advisor_id=advisor["advisor_id"],
            client_id=client_id, created_at=now, expires_at=now+ttl, consumed_at=None))
        conn.execute(text("""
            UPDATE clients SET email = :email, client_access_enabled = true,
                invitation_sent_at = CASE WHEN client_access_enabled AND invitation_sent_at IS NULL
                    THEN NULL ELSE :now END
            WHERE id = :client_id AND advisor_id = :advisor_id AND company_id = :company_id
        """), {**advisor, "email": email, "now": now, "client_id": client_id})
        _send_auth_email(email, raw, purpose)
    return {"ok": True, "client_id": client_id, "message": "Invitation email sent" if purpose == "invite" else "Sign-in link sent"}


@app.post("/advisor-clients", status_code=201)
def add_advisor_client(payload: AdvisorAddClient, current_advisor: dict = Depends(get_current_advisor)):
    client_id = _add_advisor_client(payload, current_advisor)
    result = {"ok": True, "client_id": client_id, "invitation_sent": False}
    if payload.send_invitation:
        try:
            _invite_existing_client(client_id, current_advisor)
            result["invitation_sent"] = True
        except HTTPException as exc:
            # Client creation succeeded independently; the advisor can retry.
            result["invitation_error"] = exc.detail
    return result


@app.post("/advisor-clients/invite", status_code=202)
def invite_advisor_client(payload: AdvisorInviteClient, current_advisor: dict = Depends(get_current_advisor)):
    return _invite_existing_client(payload.client_id, current_advisor, payload.email)


@app.post("/client-invitations", status_code=202)
def send_client_invitation(payload: EmailClientInvite, current_advisor: dict = Depends(get_current_advisor)):
    # Compatibility with the existing advisor frontend.
    client_id = _add_advisor_client(payload, current_advisor, reuse_existing=True)
    return _invite_existing_client(client_id, current_advisor)


@app.post("/advisor-clients/resend-invitation", status_code=202)
def advisor_resend_invitation(payload: AdvisorResendInvitation, current_advisor: dict = Depends(get_current_advisor)):
    return _invite_existing_client(payload.client_id, current_advisor)


@app.post("/client-auth/request-link", status_code=202)
def request_client_sign_in(payload: ClientLoginRequest):
    # Identical public response whether or not email belongs to a client.
    email = _normalize_email(str(payload.email))
    with engine.connect() as conn:
        rows = conn.execute(text("""
            SELECT c.id, c.advisor_id, c.company_id, c.first_name, c.last_name,
                   c.created_at, a.email AS advisor_email
              FROM clients c LEFT JOIN advisors a ON a.id = c.advisor_id
             WHERE lower(c.email) = :email AND c.is_active = true AND c.client_access_enabled = true
             ORDER BY c.created_at, c.id
        """), {"email": email}).fetchall()
    # Basic per-email throttling. Also enforce IP-based throttling at the edge
    # before opening this public endpoint to the internet.
    with engine.connect() as conn:
        recent = conn.execute(text("""
            SELECT 1 FROM client_auth_links
            WHERE purpose = 'login' AND email = :email
              AND created_at > :cutoff LIMIT 1
        """), {"email": email, "cutoff": datetime.now(timezone.utc) - timedelta(seconds=60)}).first()
    if recent:
        return {"ok": True, "message": "If an account exists, a sign-in link will be emailed"}
    pairs = [(row, _new_link("login", email, row.company_id, row.advisor_id, client_id=row.id))
             for row in rows]
    pairs = [(row, token) for row, token in pairs if token]
    rows = [row for row, token in pairs]
    tokens = [token for row, token in pairs]
    if tokens:
        # Send a single email even when the address belongs to more than one
        # client record. Keep distinct account links rather than guessing which
        # advisor/client identity should be used.
        labels = [
            f"Advisor {row.advisor_email or 'not listed'} — "
            f"{row.first_name} {row.last_name} — Created {str(row.created_at)[:10]}"
            for row in rows
        ]
        _send_auth_email(email, tokens[0], "login", additional_tokens=tokens[1:],
                         account_labels=labels)
    return {"ok": True, "message": "If an account exists, a sign-in link will be emailed"}


@app.post("/client-auth/verify-link")
def verify_client_link(payload: ClientLinkVerify, response: Response):
    now = datetime.now(timezone.utc)
    digest = hashlib.sha256(payload.token.encode()).hexdigest()
    # Atomic one-time redemption. A token is marked consumed even if an account
    # has since been deactivated; a second redemption is never accepted.
    with engine.begin() as conn:
        link = conn.execute(text("""
            UPDATE client_auth_links
               SET consumed_at = :now
             WHERE token_hash = :digest AND consumed_at IS NULL AND expires_at > :now
         RETURNING purpose, email, first_name, last_name, company_id, advisor_id, client_id
        """), {"digest": digest, "now": now}).mappings().first()
        if not link:
            raise HTTPException(status_code=401, detail="Link expired or already used")

        if link["client_id"]:
            client_id = link["client_id"]
            active = conn.execute(text("""
                SELECT 1 FROM clients WHERE id = :id AND company_id = :company_id
                  AND advisor_id = :advisor_id AND is_active = true
                  AND client_access_enabled = true AND lower(email) = :email
            """), {"id": client_id, "company_id": link["company_id"],
                   "advisor_id": link["advisor_id"], "email": link["email"]}).first()
            if not active:
                raise HTTPException(status_code=403, detail="Client access is inactive")
        elif link["purpose"] == "invite":
            # Serialize registration for this advisor and email. FOR UPDATE on
            # an existing row alone cannot lock the absence of a client record.
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {
                "key": "client:" + link["company_id"] + ":" + link["advisor_id"] + ":" + link["email"]
            })
            # Email ownership is proved by receiving the invitation in that inbox.
            # Reuse an existing identity for this advisor rather than duplicate it.
            existing = conn.execute(text("""
                SELECT id, is_active, client_access_enabled FROM clients
                 WHERE lower(email) = :email AND company_id = :company_id
                   AND advisor_id = :advisor_id
                 ORDER BY created_at LIMIT 1 FOR UPDATE
            """), {"email": link["email"], "company_id": link["company_id"],
                   "advisor_id": link["advisor_id"]}).mappings().first()
            if existing:
                if not existing["is_active"] or not existing["client_access_enabled"]:
                    raise HTTPException(status_code=403, detail="Client access is inactive")
                client_id = existing["id"]
            else:
                client_id = str(uuid.uuid4())
                conn.execute(text("""
                    INSERT INTO clients (id, company_id, advisor_id, first_name, last_name,
                                         email, is_active, created_at, client_access_enabled)
                    VALUES (:id, :company_id, :advisor_id, :first_name, :last_name,
                            :email, true, :created_at, true)
                """), {"id": client_id, "company_id": link["company_id"],
                       "advisor_id": link["advisor_id"],
                       "first_name": link["first_name"], "last_name": link["last_name"],
                       "email": link["email"], "created_at": now.isoformat()})
        else:
            raise HTTPException(status_code=401, detail="Invalid sign-in link")
        updated = conn.execute(text("""
            UPDATE clients SET first_login_at = COALESCE(first_login_at, :now)
            WHERE id = :id AND advisor_id = :advisor_id AND company_id = :company_id
        """), {"now": now, "id": client_id, "advisor_id": link["advisor_id"],
               "company_id": link["company_id"]})
        if updated.rowcount != 1:
            raise HTTPException(status_code=403, detail="Client access is inactive")

    _set_client_cookie(response, client_id, link["advisor_id"], link["company_id"])
    return {"ok": True, "client_id": client_id,
            "company_id": link["company_id"], "advisor_id": link["advisor_id"]}


@app.get("/client-auth/me")
def client_session_status(current_client: dict = Depends(get_current_client)):
    # Return the display name only for the authenticated client identity.
    with engine.connect() as conn:
        client = conn.execute(text("""
            SELECT first_name, last_name FROM clients
             WHERE id = :client_id AND advisor_id = :advisor_id
               AND company_id = :company_id AND is_active = true
        """), current_client).mappings().first()
    if not client:
        raise HTTPException(status_code=401, detail="Client session invalid")
    return {"ok": True, **current_client,
            "first_name": client["first_name"], "last_name": client["last_name"]}


@app.post("/client-auth/logout")
def client_logout(request: Request, response: Response):
    raw = request.cookies.get("client_access_token")
    if raw:
        digest = hashlib.sha256(raw.encode()).hexdigest()
        with engine.begin() as conn:
            conn.execute(text("""
                UPDATE client_login_sessions SET revoked_at = :now
                WHERE token_hash = :digest AND revoked_at IS NULL
            """), {"now": datetime.now(timezone.utc), "digest": digest})
    response.delete_cookie("client_access_token", path="/", secure=True, httponly=True, samesite="lax")
    return {"ok": True}


# Advisor-only client profile. Identity and invitation email are managed separately.
class AdvisorClientProfile(BaseModel):
    date_of_birth: date | None = None
    marital_status: str = Field(default="", max_length=100)
    spouse_partner: str = Field(default="", max_length=500)
    family: str = Field(default="", max_length=4000)
    occupation: str = Field(default="", max_length=500)
    employment_status: str = Field(default="", max_length=100)
    notes: str = Field(default="", max_length=8000)

    class Config:
        extra = "forbid"


def _require_profile_client(conn, client_id, advisor, lock=False):
    query = """SELECT id FROM clients WHERE id = :client_id
        AND advisor_id = :advisor_id AND company_id = :company_id
        AND is_active = true"""
    if lock:
        query += " FOR UPDATE"
    if not conn.execute(text(query), {**advisor, "client_id": client_id}).first():
        raise HTTPException(status_code=404, detail="Client not found")


@app.get("/advisor-clients/{client_id}/profile")
def read_advisor_client_profile(client_id: str, response: Response,
                                current_advisor: dict = Depends(get_current_advisor)):
    response.headers["Cache-Control"] = "no-store"
    with engine.connect() as conn:
        _require_profile_client(conn, client_id, current_advisor)
        row = conn.execute(text("""SELECT profile, updated_at FROM advisor_client_profiles
            WHERE client_id = :client_id"""), {"client_id": client_id}).mappings().first()
    return {"profile": row["profile"] if row else {},
            "updated_at": row["updated_at"] if row else None}


@app.put("/advisor-clients/{client_id}/profile")
def save_advisor_client_profile(client_id: str, payload: AdvisorClientProfile,
                                response: Response,
                                current_advisor: dict = Depends(get_current_advisor)):
    response.headers["Cache-Control"] = "no-store"
    if payload.date_of_birth and payload.date_of_birth > date.today():
        raise HTTPException(status_code=422, detail="Date of birth cannot be in the future")
    profile = json.loads(payload.json())
    profile = {k: v.strip() if isinstance(v, str) else v for k, v in profile.items()}
    with engine.begin() as conn:
        _require_profile_client(conn, client_id, current_advisor, lock=True)
        row = conn.execute(text("""INSERT INTO advisor_client_profiles (client_id, profile, updated_at)
            VALUES (:client_id, CAST(:profile AS jsonb), now())
            ON CONFLICT (client_id) DO UPDATE SET profile = EXCLUDED.profile, updated_at = now()
            RETURNING updated_at"""), {"client_id": client_id, "profile": json.dumps(profile)}).mappings().one()
    return {"ok": True, "profile": profile, "updated_at": row["updated_at"]}


# Meeting notes are advisor-only and deliberately excluded from client APIs.
class AdvisorMeetingNote(BaseModel):
    meeting_date: date
    notes: str = Field(min_length=1, max_length=20000)

    class Config:
        extra = "forbid"


def _meeting_note_values(payload):
    notes = payload.notes.strip()
    if not notes:
        raise HTTPException(status_code=422, detail="Meeting notes cannot be blank")
    return {"meeting_date": payload.meeting_date, "notes": notes}


@app.get("/advisor-clients/{client_id}/meeting-notes")
def list_meeting_notes(client_id: str, response: Response,
                       current_advisor: dict = Depends(get_current_advisor)):
    response.headers["Cache-Control"] = "no-store"
    with engine.begin() as conn:
        _require_profile_client(conn, client_id, current_advisor, lock=True)
        rows = conn.execute(text("""SELECT id, meeting_date, notes, created_at, updated_at
            FROM advisor_client_meeting_notes WHERE client_id = :client_id
            ORDER BY meeting_date DESC, created_at DESC, id DESC"""),
            {"client_id": client_id}).mappings().all()
    return {"notes": [dict(row) for row in rows]}


@app.post("/advisor-clients/{client_id}/meeting-notes", status_code=201)
def add_meeting_note(client_id: str, payload: AdvisorMeetingNote, response: Response,
                     current_advisor: dict = Depends(get_current_advisor)):
    response.headers["Cache-Control"] = "no-store"
    values = _meeting_note_values(payload)
    with engine.begin() as conn:
        _require_profile_client(conn, client_id, current_advisor, lock=True)
        row = conn.execute(text("""INSERT INTO advisor_client_meeting_notes
            (id, client_id, meeting_date, notes) VALUES (:id, :client_id, :meeting_date, :notes)
            RETURNING id, meeting_date, notes, created_at, updated_at"""),
            {**values, "id": str(uuid.uuid4()), "client_id": client_id}).mappings().one()
    return {"ok": True, "note": dict(row)}


@app.put("/advisor-clients/{client_id}/meeting-notes/{note_id}")
def edit_meeting_note(client_id: str, note_id: str, payload: AdvisorMeetingNote, response: Response,
                      current_advisor: dict = Depends(get_current_advisor)):
    response.headers["Cache-Control"] = "no-store"
    values = _meeting_note_values(payload)
    with engine.begin() as conn:
        _require_profile_client(conn, client_id, current_advisor, lock=True)
        row = conn.execute(text("""UPDATE advisor_client_meeting_notes
            SET meeting_date = :meeting_date, notes = :notes, updated_at = now()
            WHERE id = :id AND client_id = :client_id
            RETURNING id, meeting_date, notes, created_at, updated_at"""),
            {**values, "id": note_id, "client_id": client_id}).mappings().first()
        if not row:
            raise HTTPException(status_code=404, detail="Meeting note not found")
    return {"ok": True, "note": dict(row)}


@app.delete("/advisor-clients/{client_id}/meeting-notes/{note_id}")
def delete_meeting_note(client_id: str, note_id: str, response: Response,
                        current_advisor: dict = Depends(get_current_advisor)):
    response.headers["Cache-Control"] = "no-store"
    with engine.begin() as conn:
        _require_profile_client(conn, client_id, current_advisor, lock=True)
        row = conn.execute(text("""DELETE FROM advisor_client_meeting_notes
            WHERE id = :id AND client_id = :client_id RETURNING id"""),
            {"id": note_id, "client_id": client_id}).first()
        if not row:
            raise HTTPException(status_code=404, detail="Meeting note not found")
    return {"ok": True}


@app.delete("/advisor-clients/{client_id}")
def delete_advisor_client(client_id: str, request: Request, response: Response,
                          current_advisor: dict = Depends(get_current_advisor)):
    """Permanently remove one advisor-owned client and associated records."""
    response.headers["Cache-Control"] = "no-store"
    if request.headers.get("origin") not in {
        "https://app.whealthchat.ai", "https://demo.whealthchat.ai"
    } or request.headers.get("X-Confirm-Delete") != "yes":
        raise HTTPException(status_code=403, detail="Deletion confirmation required")
    params = {**current_advisor, "client_id": client_id}
    with engine.begin() as conn:
        # Serialize with the existing invitation flow.
        conn.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
                     {"key": "invite-client:" + client_id})
        row = conn.execute(text("""
            SELECT id, email FROM clients WHERE id = :client_id
              AND advisor_id = :advisor_id AND company_id = :company_id
            FOR UPDATE
        """), params).mappings().first()
        if not row:
            raise HTTPException(status_code=404, detail="Client not found")
        params["email"] = _normalize_email(row["email"]) if row["email"] else None
        # Also invalidate legacy unbound invitation links for this email,
        # within this advisor/company only.
        conn.execute(text("""
            DELETE FROM client_auth_links
             WHERE advisor_id = :advisor_id AND company_id = :company_id
               AND (client_id = :client_id OR
                    (client_id IS NULL AND lower(email) = :email))
        """), params)
        for table in (client_login_sessions, client_sessions):
            conn.execute(table.delete().where(
                table.c.client_id == client_id,
                table.c.advisor_id == current_advisor["advisor_id"],
                table.c.company_id == current_advisor["company_id"],
            ))
        # The existing foreign keys cascade to profiles and meeting notes.
        conn.execute(clients.delete().where(
            clients.c.id == client_id,
            clients.c.advisor_id == current_advisor["advisor_id"],
            clients.c.company_id == current_advisor["company_id"],
        ))
    return {"ok": True}
