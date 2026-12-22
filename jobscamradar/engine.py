"""Explainable rule engine for Indian job-scam signals.

Pure standard library, fully offline. Every point in the 0-100 score is
traceable to a named rule plus the exact text that triggered it, so a job
seeker (or a reviewer) can see *why* a listing looks risky instead of
trusting a black box.

Design notes
------------
* Rules are data, not scattered if-statements: add a scam phrase by adding
  one tuple to ``RULES``.
* "We never charge a fee" must NOT trigger the fee rule, so weak fee phrases
  are suppressed when an explicit no-fee statement is present, while strong
  signals (security deposit, laptop charge, "UPI pe bhejo") always count.
* Positive signals (company-domain email, office address with PIN code)
  subtract points, capped so a polished scam cannot buy its way to zero
  with cosmetics alone.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# (rule_id, points, [regex patterns], human reason, what to do)
RULES = [
    ("upfront_money", 30,
     [r"security deposit", r"refundable deposit", r"laptop (charge|deposit|fee)",
      r"training (fee|charge)", r"joining fee", r"document verification (fee|charge)",
      r"id card (fee|charge)", r"advance payment", r"deposit (karna|karo|bharna|jama)",
      r"(paisa|paise|payment) (bhejo|bhejna|transfer karo)", r"upi (pe|par|me) (bhejo|pay|payment)",
      r"pay (rs\.?|₹)?\s*[\d,]+ (for|to) (confirm|book|secure)"],
     "Asks for money before joining (deposit / laptop / training charge)",
     "A genuine employer never charges you to join. Do not pay."),
    ("registration_fee", 25,
     [r"registration fee", r"registration charge", r"processing fee",
      r"form (fee|charge)", r"fees? jama (karna|karo)", r"fee lagegi"],
     "Registration / processing fee demanded",
     "Legitimate hiring has no registration fee. Walk away."),
    ("no_interview", 15,
     [r"no interview", r"without interview", r"bina interview", r"direct joining",
      r"direct selection", r"interview nahi hoga"],
     "Selection / joining promised without any interview",
     "Real employers interview. Direct joining is a classic scam hook."),
    ("guaranteed", 12,
     [r"100% (selection|guarantee|job)", r"guaranteed (job|selection|income)",
      r"pakki naukri", r"guarantee ke saath"],
     "Guaranteed job / selection promised",
     "Nobody can guarantee selection before assessing you."),
    ("personal_docs_upfront", 15,
     [r"(aadhaar|aadhar|pan card|bank details|account number|otp).{0,40}(bhejo|bhej do|send|share|whatsapp karo)",
      r"(bhejo|send|share).{0,40}(aadhaar|aadhar|pan card|bank details|otp)"],
     "Asks for Aadhaar / PAN / bank details / OTP over chat, before any offer",
     "Never share OTP or bank details. Documents go to HR only after a written offer."),
    ("urgency", 10,
     [r"urgent(ly)? (hiring|requirement|joining)", r"today only", r"limited seats?",
      r"jaldi (karo|apply|join)", r"abhi (apply|join|call) karo", r"last date today",
      r"offer (expires|valid) today", r"turant joining", r"immediate joining"],
     "Artificial urgency / pressure to decide immediately",
     "Pressure is used so you do not verify. Take a day and check."),
    ("chat_only_contact", 10,
     [r"whatsapp (par|pe|only|karo|message)", r"telegram (par|pe|channel|group)",
      r"only whatsapp", r"call mat karo"],
     "Contact only via WhatsApp / Telegram, no official channel",
     "Ask for the company name, office address and official email."),
    ("task_earning", 18,
     [r"earn (by|from) (liking|watching|rating)", r"like (videos?|posts?) (and|&) earn",
      r"recharge task", r"prepaid task", r"task based earning", r"daily task.{0,30}earn"],
     "Task-based earning (like videos / recharge tasks)",
     "This is the prepaid-task scam pattern. Stop before any payment."),
    ("vague_work", 8,
     [r"simple (mobile|phone) work", r"mobile se (kaam|earning)", r"ghar baithe (kamao|earning)",
      r"copy paste work", r"form filling work.{0,30}(daily|per day)"],
     "Vague work description (mobile work / ghar baithe kamao)",
     "A real listing names the role, process and responsibilities."),
]

NO_FEE = re.compile(
    r"\b(no|never|zero)\b[^.]{0,30}\b(fee|charge|deposit)\b"
    r"|koi (fee|charge) nahi|(fee|charge)[^.]{0,20}\b(nahi|not charged)\b", re.I)
FREE_MAIL = re.compile(r"[\w.+-]+@(gmail|yahoo|outlook|hotmail|rediffmail)\.com", re.I)
ANY_MAIL = re.compile(r"[\w.+-]+@([\w-]+\.[\w.]+)", re.I)
COMPANY_MARKER = re.compile(
    r"\b(pvt\.?\s*ltd|ltd\.?|llp|technologies|solutions|services|systems|"
    r"consultancy|enterprises|bank|industries)\b|company\s*:", re.I)
PINCODE = re.compile(r"\b[1-9]\d{5}\b")
LOW_QUAL = re.compile(
    r"\b(12th|10th|fresher|no experience|bina experience|anyone can apply|"
    r"students? (can apply|welcome)|qualification\s*:\s*(any|12th|10th))\b", re.I)


@dataclass
class Finding:
    rule: str
    points: int
    reason: str
    evidence: str
    advice: str = ""

    def to_dict(self):
        return {"rule": self.rule, "points": self.points, "reason": self.reason,
                "evidence": self.evidence, "advice": self.advice}


@dataclass
class Report:
    score: int
    verdict: str
    findings: list = field(default_factory=list)    # risk signals
    positives: list = field(default_factory=list)   # trust signals

    def to_dict(self):
        return {"score": self.score, "verdict": self.verdict,
                "findings": [f.to_dict() for f in self.findings],
                "positives": [f.to_dict() for f in self.positives]}


def verdict_for(score: int) -> str:
    if score >= 75:
        return "VERY HIGH RISK - likely scam, do not pay or share documents"
    if score >= 50:
        return "HIGH RISK - verify the company independently before replying"
    if score >= 25:
        return "CAUTION - some warning signs, verify before proceeding"
    return "LOW RISK - no major scam signals found (still verify the employer)"


def _amounts(text):
    """Return (monthly_amounts, daily_amounts) parsed from salary mentions."""
    monthly, daily = [], []
    for m in re.finditer(r"(\d+(?:\.\d+)?)\s*lakh\s*(per month|monthly|mahina|/month)", text, re.I):
        monthly.append(float(m.group(1)) * 100000)
    for m in re.finditer(r"(?:₹|rs\.?|inr)\s*([\d,]{4,})\s*(?:/-)?\s*(per month|/month|monthly|mahina)?", text, re.I):
        val = float(m.group(1).replace(",", ""))
        if m.group(2) or val >= 8000:
            monthly.append(val)
    for m in re.finditer(r"([\d,]{4,})\s*(?:/-)?\s*(per month|/month|monthly|mahina)", text, re.I):
        monthly.append(float(m.group(1).replace(",", "")))
    for m in re.finditer(r"(?:salary|pay|income|earning|kamao|milega)\D{0,15}([\d,]{4,})", text, re.I):
        monthly.append(float(m.group(1).replace(",", "")))
    for m in re.finditer(r"(?:₹|rs\.?)?\s*([\d,]{3,})\s*(?:/-)?\s*(per day|daily|roz|prati din)", text, re.I):
        daily.append(float(m.group(1).replace(",", "")))
    return monthly, daily


def analyze(text: str) -> Report:
    if not text or not text.strip():
        raise ValueError("empty listing text")
    findings, positives = [], []
    no_fee_stated = bool(NO_FEE.search(text))

    for rule_id, points, patterns, reason, advice in RULES:
        if rule_id == "registration_fee" and no_fee_stated:
            continue  # "no registration fee" is a trust signal, not a fee demand
        for pat in patterns:
            m = re.search(pat, text, re.I)
            if m:
                findings.append(Finding(rule_id, points, reason, m.group(0).strip(), advice))
                break

    monthly, daily = _amounts(text)
    low_qual = bool(LOW_QUAL.search(text))
    top = max(monthly) if monthly else 0
    if top >= 100000:
        findings.append(Finding("salary_too_high", 25,
            f"Salary claim ₹{top:,.0f}/month is unrealistic for an entry-level listing",
            f"₹{top:,.0f}/month", "Compare with real listings for the same role and city."))
    elif top >= 60000 and low_qual:
        findings.append(Finding("salary_too_high", 20,
            f"₹{top:,.0f}/month offered to 12th-pass / fresher candidates",
            f"₹{top:,.0f}/month", "Entry-level chat/data roles rarely pay this. Verify independently."))
    elif top >= 40000 and low_qual:
        findings.append(Finding("salary_too_high", 12,
            f"₹{top:,.0f}/month for 12th-pass / no-experience candidates is well above market",
            f"₹{top:,.0f}/month", "Ask for the company name and written JD before sharing anything."))
    if daily and max(daily) >= 1000:
        pts = 20 if max(daily) >= 2000 else 12
        findings.append(Finding("daily_income_claim", pts,
            f"Daily earning claim of ₹{max(daily):,.0f}/day",
            f"₹{max(daily):,.0f}/day", "Daily-payout promises are a hallmark of task scams."))

    mail = ANY_MAIL.search(text)
    if FREE_MAIL.search(text):
        findings.append(Finding("free_email_recruiter", 12,
            "Recruiter uses a free email (Gmail/Yahoo/etc.), not a company domain",
            FREE_MAIL.search(text).group(0),
            "Ask for an email on the company domain and check the domain exists."))
    elif mail:
        positives.append(Finding("company_domain_email", -8,
            "Contact email is on a company domain", mail.group(0)))

    if not COMPANY_MARKER.search(text):
        findings.append(Finding("no_company_name", 10,
            "No identifiable company name (no Pvt Ltd / Ltd / named employer)",
            "(company name missing)", "Ask: which company, which city, what is the office address?"))
    if PINCODE.search(text):
        positives.append(Finding("office_pincode", -6,
            "Listing includes a PIN-code address you can verify", PINCODE.search(text).group(0)))
    if no_fee_stated:
        positives.append(Finding("no_fee_stated", -10,
            "Listing explicitly says no fee is charged", NO_FEE.search(text).group(0).strip()))
    if re.search(r"walk[- ]?in interview|interview at (our|the) office|hr round|assessment test", text, re.I):
        positives.append(Finding("real_process", -6,
            "Describes a real interview/assessment process",
            re.search(r"walk[- ]?in interview|interview at (our|the) office|hr round|assessment test",
                      text, re.I).group(0)))

    risk = sum(f.points for f in findings)
    trust = max(sum(f.points for f in positives), -20)  # cap cosmetic trust
    score = max(0, min(100, risk + trust))
    findings.sort(key=lambda f: -f.points)
    return Report(score=score, verdict=verdict_for(score),
                  findings=findings, positives=positives)
