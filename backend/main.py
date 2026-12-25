from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pathlib import Path
import sqlite3, re, hashlib, datetime, random

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / "data" / "sentinelmail.db"
app = FastAPI(title="SentinelMail API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS emails(id INTEGER PRIMARY KEY, sender TEXT, subject TEXT, theme TEXT, classification TEXT, risk INTEGER, received TEXT, domain TEXT, body TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY AUTOINCREMENT, case_ref TEXT, title TEXT, summary TEXT, severity TEXT, status TEXT, owner TEXT, created_at TEXT)""")
        if c.execute("SELECT COUNT(*) FROM emails").fetchone()[0] == 0:
            seed_data(c)
        if c.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0:
            for row in [
                ("SM-CASE-001","Supplier bank-detail change","Possible payment diversion across related messages.","Critical","Open","Security Operations"),
                ("SM-CASE-002","Lookalike brand campaign","Multiple messages using similar display names and domains.","High","Investigating","Analyst 02"),
                ("SM-CASE-003","Credential reset lure","Suspicious account verification links reported by staff.","Medium","Monitoring","IT Helpdesk")]:
                c.execute("INSERT INTO cases(case_ref,title,summary,severity,status,owner,created_at) VALUES(?,?,?,?,?,?,?)",(*row,datetime.datetime.now().strftime("%Y-%m-%d %H:%M")))
def seed_data(c):
    domains=["acme-payments.example","micros0ft-support.example","hr-careers.example","trusted-service.example","supplier-billing.example","secure-login-check.example","campus-notice.example","cloud-docs.example","payroll-update.example","vendor-portal.example","helpdesk-alert.example","account-verify.example"]
    themes=["Payment fraud","Credential theft","Brand impersonation","HR / payroll","Document sharing","General communication"]
    subjects=["Urgent invoice correction","Verify your account now","Updated employee policy","Shared document awaiting review","New bank details for payment","Mailbox storage warning","Monthly account statement","Payroll information update","Unusual sign-in detected","Supplier remittance advice","Action required: password reset","Purchase order confirmation"]
    senders=["finance-update","security-alert","hr-team","billing","support","accounts","no-reply","payroll","vendor.notice","service-desk","document-share","admin"]
    bodies=[
      "Please process this payment today using the revised bank details.",
      "Your account will be suspended unless you verify your password immediately.",
      "Please review the attached employee policy and confirm receipt.",
      "A document has been shared with you. Sign in to view the file.",
      "We have detected an unusual sign-in. Confirm your account details.",
      "Your monthly statement is ready for secure review."
    ]
    for i in range(1,121):
        d=domains[(i*7)%len(domains)]; theme=themes[(i*5)%len(themes)]
        if i%8 in (0,1,2): cls="Phishing"; risk=random.randint(76,98)
        elif i%5==0: cls="Suspicious"; risk=random.randint(42,72)
        else: cls="Legitimate"; risk=random.randint(3,35)
        if theme=="Payment fraud": risk=max(risk,75) if cls=="Phishing" else risk
        sender=f"{senders[i%len(senders)]}@{d}"
        subject=subjects[i%len(subjects)]
        received=(datetime.datetime(2026,12,24,8,0)+datetime.timedelta(minutes=i*3)).strftime("%d Dec %H:%M")
        body=bodies[i%len(bodies)]
        c.execute("INSERT INTO emails(sender,subject,theme,classification,risk,received,domain,body) VALUES(?,?,?,?,?,?,?,?)",(sender,subject,theme,cls,risk,received,d,body))

@app.on_event("startup")
def startup(): init_db()
class AnalyzeRequest(BaseModel):
    raw_email: str
    context: str = "General business email"
class CaseRequest(BaseModel):
    title: str
    summary: str = ""
    severity: str = "Medium"
    owner: str = "Security Operations"

@app.get("/api/health")
def health(): return {"status":"ok","product":"SentinelMail","database":"SQLite local demo"}
@app.get("/api/emails")
def emails():
    with connect() as c: return [dict(x) for x in c.execute("SELECT * FROM emails ORDER BY risk DESC,id DESC")]
@app.get("/api/cases")
def cases():
    with connect() as c: return [dict(x) for x in c.execute("SELECT * FROM cases ORDER BY id DESC")]
@app.post("/api/cases")
def create_case(x:CaseRequest):
    ref="SM-CASE-"+datetime.datetime.now().strftime("%H%M%S")
    with connect() as c:
        cur=c.execute("INSERT INTO cases(case_ref,title,summary,severity,status,owner,created_at) VALUES(?,?,?,?,?,?,?)",(ref,x.title,x.summary,x.severity,"Open",x.owner,datetime.datetime.now().strftime("%Y-%m-%d %H:%M")))
        row=c.execute("SELECT * FROM cases WHERE id=?",(cur.lastrowid,)).fetchone()
        return dict(row)
@app.post("/api/analyze")
def analyze(x:AnalyzeRequest):
    raw=x.raw_email
    low=raw.lower()
    findings=[]; score=8
    def add(label,severity,points):
        nonlocal score
        findings.append({"label":label,"severity":severity}); score+=points
    sender=re.search(r"^from:\s*(.+)$",raw,re.I|re.M)
    reply=re.search(r"^reply-to:\s*(.+)$",raw,re.I|re.M)
    if sender and reply and sender.group(1).split("@")[-1].strip(" >") not in reply.group(1):
        add("From and Reply-To domains differ","High",28)
    if re.search(r"urgent|immediately|within \d+ hours|suspended|late fee",low):
        add("Urgency or pressure language detected","Medium",17)
    if re.search(r"password|verify your account|login|credential",low):
        add("Credential or account-verification language","High",22)
    if re.search(r"bank details|wire transfer|payment|invoice|new account",low):
        add("Payment or invoice-related request","High",20)
    urls=re.findall(r"https?://[^\s<>\"']+",raw,re.I)
    if urls:
        add(f"{len(urls)} URL(s) present — inspect destination before opening","Medium",12)
    if re.search(r"\.(zip|iso|exe|js|scr|bat|hta)\b",low):
        add("Potentially risky attachment extension mentioned","High",22)
    score=min(100,score)
    classification="Phishing" if score>=70 else "Suspicious" if score>=35 else "Legitimate"
    rec="Escalate for human review; verify payment or credential requests using a trusted channel." if score>=70 else "Review sender context and links before taking action." if score>=35 else "No strong demo-rule indicators matched; normal caution still applies."
    return {"risk_score":score,"classification":classification,"summary":f"{len(findings)} indicator(s) matched by transparent demo rules.","findings":findings,"recommendation":rec,"url_count":len(urls),"sha256":hashlib.sha256(raw.encode()).hexdigest()}
