import unittest

from jobscamradar import analyze, verdict_for

FAKE = open("examples/fake-whatsapp-recruiter.txt", encoding="utf-8").read()
GENUINE = open("examples/genuine-style-listing.txt", encoding="utf-8").read()


class TestScoring(unittest.TestCase):
    def test_fake_listing_scores_very_high(self):
        r = analyze(FAKE)
        self.assertGreaterEqual(r.score, 75)
        self.assertIn("VERY HIGH", r.verdict)

    def test_genuine_listing_scores_low(self):
        r = analyze(GENUINE)
        self.assertLessEqual(r.score, 24)

    def test_no_fee_statement_is_not_a_fee_demand(self):
        r = analyze("Example Pvt Ltd hiring. We never charge any registration fee. "
                    "careers@example.in, Kanpur 208001")
        self.assertNotIn("registration_fee", [f.rule for f in r.findings])
        self.assertIn("no_fee_stated", [f.rule for f in r.positives])

    def test_deposit_still_counts_despite_no_fee_claim(self):
        r = analyze("No registration fee, but laptop security deposit Rs 5,000 bhejo.")
        self.assertIn("upfront_money", [f.rule for f in r.findings])

    def test_hinglish_fee_phrases(self):
        r = analyze("Joining ke liye fees jama karna hoga, paisa bhejo UPI pe.")
        rules = [f.rule for f in r.findings]
        self.assertIn("registration_fee", rules)
        self.assertIn("upfront_money", rules)

    def test_salary_too_high_for_12th_pass(self):
        r = analyze("12th pass fresher, salary Rs 60,000 per month, work from home.")
        self.assertIn("salary_too_high", [f.rule for f in r.findings])

    def test_normal_salary_not_flagged(self):
        r = analyze("12th pass, salary Rs 22,000 per month, Example Services Pvt Ltd")
        self.assertNotIn("salary_too_high", [f.rule for f in r.findings])

    def test_daily_income_claim(self):
        r = analyze("Earn Rs 3,000 per day from your mobile, ghar baithe kamao")
        self.assertIn("daily_income_claim", [f.rule for f in r.findings])

    def test_gmail_recruiter_flagged_company_domain_not(self):
        self.assertIn("free_email_recruiter",
                      [f.rule for f in analyze("Apply: hr.jobs@gmail.com").findings])
        r = analyze("Apply: careers@acme.in, Acme Pvt Ltd")
        self.assertNotIn("free_email_recruiter", [f.rule for f in r.findings])
        self.assertIn("company_domain_email", [f.rule for f in r.positives])

    def test_missing_company_name_flagged(self):
        r = analyze("Hiring data entry operators, salary 20000 monthly, whatsapp par message karo")
        self.assertIn("no_company_name", [f.rule for f in r.findings])

    def test_docs_upfront_flagged(self):
        r = analyze("Apna Aadhaar aur bank details bhejo, joining kal hai")
        self.assertIn("personal_docs_upfront", [f.rule for f in r.findings])

    def test_score_always_within_0_100(self):
        self.assertLessEqual(analyze(FAKE * 3).score, 100)
        self.assertGreaterEqual(analyze(GENUINE).score, 0)

    def test_empty_text_rejected(self):
        with self.assertRaises(ValueError):
            analyze("   ")

    def test_verdict_bands(self):
        self.assertIn("LOW", verdict_for(0))
        self.assertIn("CAUTION", verdict_for(30))
        self.assertIn("HIGH RISK", verdict_for(60))
        self.assertIn("VERY HIGH", verdict_for(90))

    def test_every_finding_has_evidence(self):
        for f in analyze(FAKE).findings:
            self.assertTrue(f.evidence.strip())


if __name__ == "__main__":
    unittest.main()
