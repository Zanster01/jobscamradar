# JobScamRadar 🇮🇳

**Paste any Indian job listing or WhatsApp recruiter message → scam-risk score (0–100) with the exact reasons.**

Fake BPO / data-entry jobs ask job seekers for registration fees, security deposits and
"laptop charges" every day. JobScamRadar is an explainable, offline rule engine tuned for
how these scams actually sound in India — including Hinglish phrases like
*"fees jama karna hoga"*, *"UPI pe bhejo"* and *"bina interview direct joining"*.

- 🔒 **100% offline, stdlib-only Python** — no API keys, no uploads, runs anywhere
- 🧾 **Explainable** — every point traces to a named rule + the exact text that triggered it
- 🗣️ **Hinglish-aware** — fee/deposit/urgency phrases in English *and* Hinglish
- 🌐 **Single-file web demo** — open `demo.html` in any browser, no server needed

## Demo

```console
$ python3 -m jobscamradar examples/fake-whatsapp-recruiter.txt
Scam risk score: 100/100
Verdict: VERY HIGH RISK - likely scam, do not pay or share documents

Warning signs found:
  [+30] Asks for money before joining (deposit / laptop / training charge)
        evidence: "security deposit"
        -> A genuine employer never charges you to join. Do not pay.
  [+25] Registration / processing fee demanded
        evidence: "registration fee"
        -> Legitimate hiring has no registration fee. Walk away.
  [+20] ₹65,000/month offered to 12th-pass / fresher candidates
        evidence: "₹65,000/month"
        -> Entry-level chat/data roles rarely pay this. Verify independently.
  [+15] Selection / joining promised without any interview
        evidence: "bina interview"
  ...
```

| Example (`examples/`) | Score | Verdict |
|---|---|---|
| `fake-whatsapp-recruiter.txt` | **100/100** | VERY HIGH RISK |
| `suspicious-medium.txt` | **54/100** | HIGH RISK |
| `genuine-style-listing.txt` | **0/100** | LOW RISK |

All examples are fictional, written for this project.

## Quick start

```bash
git clone <this-repo> && cd jobscamradar
python3 -m jobscamradar examples/fake-whatsapp-recruiter.txt   # analyse a file
python3 -m jobscamradar --text "Earn Rs 3000 per day, like videos and earn"
cat listing.txt | python3 -m jobscamradar --json               # stdin + JSON out
python3 -m unittest discover -s tests -v                       # 15 tests
# or just open demo.html in a browser
```

Requires Python 3.9+. No dependencies. `pip install .` also works (adds a `jobscamradar` command).

## How it works

Rules are **data, not scattered if-statements** (`jobscamradar/engine.py`): each rule is
`(id, points, regex patterns, reason, advice)`. Signals include:

| Signal | Points | Why |
|---|---|---|
| Upfront money (security/laptop deposit, "UPI pe bhejo") | +30 | The #1 Indian job-scam pattern |
| Registration / processing fee | +25 | Genuine employers never charge to hire |
| Salary too high for 12th-pass/fresher (₹40k/₹60k/₹1L bands) | +12…+25 | Bait salaries vs. real entry-level market |
| Daily-income claims (₹1,000+/day) | +12…+20 | Task-scam hallmark |
| Aadhaar/PAN/bank details/OTP asked over chat | +15 | Identity-theft / fraud setup |
| No interview / direct joining, guaranteed selection | +15 / +12 | Real hiring assesses you |
| Gmail/Yahoo recruiter, WhatsApp/Telegram-only contact | +12 / +10 | No verifiable employer identity |
| Urgency ("limited seats", "jaldi karo"), vague work ("ghar baithe kamao") | +10 / +8 | Pressure + no real role described |
| No identifiable company name | +10 | Nothing to verify |

Trust signals subtract points (capped at −20 so cosmetics can't whitewash a scam):
company-domain email (−8), PIN-code office address (−6), explicit "we never charge a fee"
(−10), real interview process (−6). A "no registration fee" statement correctly does **not**
trigger the fee rule — but a laptop deposit still counts even if the listing claims no fee.

Verdict bands: 0–24 Low · 25–49 Caution · 50–74 High · 75–100 Very high risk.

## Honest limitations

- **Rule-based, not ML (yet).** It catches known phrasing; a carefully written scam with a
  company-domain lookalike email and a realistic salary can score low. A low score is
  *not* proof a job is genuine — always verify the employer independently.
- Salary bands are tuned for entry-level BPO/data/chat roles in India; senior/specialist
  listings will be over-flagged on salary if they mention "fresher" oddly.
- Hinglish coverage is phrase-based, not a language model; new slang needs new rules
  (which is why rules are one-line additions).
- It analyses text only — it does not check whether a company/domain actually exists.

## Roadmap

- [ ] Labelled synthetic dataset (100 listings) + scikit-learn classifier beside the rules
- [ ] Hindi explanations toggle
- [ ] Browser bookmarklet for job portals
- [ ] Community-reported scam phrases (anonymised)

## Project structure

```
jobscamradar/   engine.py (rules + scoring) · cli.py · __main__.py
examples/       fake / suspicious / genuine-style fictional listings
tests/          15 unittest cases
demo.html       single-file offline demo (mirrors the Python rules)
```

## License

MIT — see [LICENSE](LICENSE). Built by **Tushar Parihar** ([Zanster01](https://github.com/Zanster01)) ·
part of an offline-first toolkit for Indian problems (SheetSaaf, SMSKhata).
