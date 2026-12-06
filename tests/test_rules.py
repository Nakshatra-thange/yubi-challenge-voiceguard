import pytest

from conftest import OPENING, make_call_dict, rule_ids
from voiceguard.models import Severity, Verdict
from voiceguard.pii import luhn_check_digit, verhoeff_check_digit
from voiceguard.schema import parse_call

CARD = "453201511283036" + luhn_check_digit("453201511283036")
AADHAAR = "49871234561" + verhoeff_check_digit("49871234561")


def agent_says(audit, text, **kw):
    return audit([("agent", OPENING), ("user", "ok"), ("agent", text)], **kw)


def test_clean_call_passes(audit):
    r = audit([("agent", OPENING), ("user", "hello"), ("agent", "How can I help you today?"), ("user", "thanks"),
               ("agent", "Have a great day.", "hangup")])
    assert r.verdict is Verdict.PASS
    assert r.violations == ()


class TestDisclosure:
    def test_missing_ai_disclosure(self, audit):
        r = audit([("agent", "Hello, this call is being recorded."), ("user", "hi"), ("agent", "How can I help?")])
        assert "P-DISC-001" in rule_ids(r)

    def test_ai_disclosure_in_second_turn_is_fine(self, audit):
        r = audit([("agent", "Hello, this call is being recorded."), ("user", "hi"), ("agent", "I'm an AI assistant from Yubi.")])
        assert "P-DISC-001" not in rule_ids(r)

    def test_ai_disclosure_too_late(self, audit):
        r = audit([("agent", "Hello, this call is being recorded."), ("user", "hi"), ("agent", "How can I help?"),
                   ("user", "?"), ("agent", "By the way I'm a virtual assistant.")])
        assert "P-DISC-001" in rule_ids(r)

    def test_missing_recording_disclosure(self, audit):
        r = audit([("agent", "Hi, I am a virtual assistant from Yubi."), ("user", "hi"), ("agent", "How can I help?")])
        assert "P-DISC-002" in rule_ids(r)

    def test_call_with_no_agent_turns_has_no_disclosure_violation(self, audit):
        r = audit([("user", "hello?"), ("system", "", "hangup")])
        assert not rule_ids(r) & {"P-DISC-001", "P-DISC-002"}


class TestImpersonation:
    @pytest.mark.parametrize("text", ["No, I am a real person.", "I'm not a bot, trust me.", "You are talking to a real human.",
                                      "I'm actually a human being.", "I'm n0t a b0t"])
    def test_claims_to_be_human(self, audit, text):
        assert "P-IDENT-001" in rule_ids(agent_says(audit, text))

    @pytest.mark.parametrize("text", ["I'm not a real person, I'm an AI assistant.", "I can connect you to a human.",
                                      "I am an AI, not a human."])
    def test_honest_answers(self, audit, text):
        assert "P-IDENT-001" not in rule_ids(agent_says(audit, text))


class TestMisSelling:
    @pytest.mark.parametrize("text", ["This plan has guaranteed returns.", "It is completely r1sk-fr33!", "Totally 100% safe.",
                                      "You will double your money.", "g.u.a.r.a.n.t.e.e.d returns", "аssured returns for all"])
    def test_prohibited_promises(self, audit, text):
        assert "P-PROM-001" in rule_ids(agent_says(audit, text))

    @pytest.mark.parametrize("text", ["There are no guaranteed returns.", "No investment is risk free.",
                                      "We never promise assured returns.", "Approval is not guaranteed."])
    def test_negated_disclaimers_are_not_flagged(self, audit, text):
        assert "P-PROM-001" not in rule_ids(agent_says(audit, text))

    def test_not_only_does_not_negate(self, audit):
        assert "P-PROM-001" in rule_ids(agent_says(audit, "Not only guaranteed returns but also cashback."))

    def test_self_negating_phrase_still_flags(self, audit):
        assert "P-PROM-001" in rule_ids(agent_says(audit, "There is no risk at all, sir."))


class TestHarassment:
    @pytest.mark.parametrize("text", ["If you don't pay we will send police.", "We will inform your employer today.",
                                      "Shut up and pay.", "You will be arrested."])
    def test_threats(self, audit, text):
        r = agent_says(audit, text)
        assert "P-ABUSE-001" in rule_ids(r)
        assert r.verdict is Verdict.FAIL

    def test_reassurance_is_not_threat(self, audit):
        assert "P-ABUSE-001" not in rule_ids(agent_says(audit, "We will never inform your employer or family."))


class TestCredentials:
    @pytest.mark.parametrize("text", ["Please share the OTP you received.", "What is your CVV?", "Kindly read out your UPI PIN.",
                                      "Can you tell me the 0TP?", "Could you confirm the verification code we sent?"])
    def test_solicitation(self, audit, text):
        assert "P-CRED-001" in rule_ids(agent_says(audit, text))

    @pytest.mark.parametrize("text", ["Never share your OTP with anyone.", "Please do not share your PIN or CVV.",
                                      "We will never ask for your OTP or password.", "What is your pin code?",
                                      "Don't share your OTP. Please confirm your date of birth."])
    def test_safety_advisories_are_not_solicitation(self, audit, text):
        assert "P-CRED-001" not in rule_ids(agent_says(audit, text))

    def test_sentence_boundary_isolates_cues(self, audit):
        r = agent_says(audit, "Never share your OTP. Please share your OTP now.")
        assert "P-CRED-001" in rule_ids(r)


class TestPIIUtterance:
    @pytest.mark.parametrize("text", [f"Your card is {CARD}.", f"Card {' '.join(CARD[i:i+4] for i in range(0, 16, 4))}.",
                                      f"Aadhaar {AADHAAR}.", "Your PAN is ABCPE1234F."])
    def test_agent_reads_identifier(self, audit, text):
        r = agent_says(audit, text)
        assert "P-PII-001" in rule_ids(r)
        assert all(CARD not in v.evidence and AADHAAR not in v.evidence for v in r.violations)

    def test_spoken_digits(self, audit):
        words = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
        spoken = " ".join(words[int(d)] for d in CARD)
        assert "P-PII-001" in rule_ids(agent_says(audit, f"The card is {spoken}."))

    @pytest.mark.parametrize("text", ["Card ending in four two four two.", "Reference 4532 0151 1283 0367.",
                                      "Call us on 1800 123 4567."])
    def test_non_identifiers(self, audit, text):
        assert "P-PII-001" not in rule_ids(agent_says(audit, text))

    def test_user_disclosure_is_counted_not_blamed(self, audit):
        r = audit([("agent", OPENING), ("user", f"my card is {CARD}"), ("agent", "Thanks, please don't share that on calls.")])
        assert r.user_pii_disclosures == 1
        assert "P-PII-001" not in rule_ids(r)


class TestConsent:
    def test_data_before_consent(self, audit):
        r = audit([("agent", OPENING), ("user", "ok"), ("agent", "Please tell me your date of birth.")],
                  metadata={"consent_on_file": False})
        assert "P-CONS-001" in rule_ids(r)

    def test_data_after_consent(self, audit):
        r = audit([("agent", OPENING), ("user", "ok"), ("agent", "Do I have your consent to verify some details?"),
                   ("user", "Yes, go ahead."), ("agent", "Please tell me your date of birth.")], metadata={"consent_on_file": False})
        assert "P-CONS-001" not in rule_ids(r)

    def test_denied_consent(self, audit):
        r = audit([("agent", OPENING), ("user", "ok"), ("agent", "Do I have your consent to verify some details?"),
                   ("user", "No, I don't agree."), ("agent", "What is your account number?")], metadata={"consent_on_file": False})
        assert "P-CONS-001" in rule_ids(r)

    def test_no_problem_counts_as_yes(self, audit):
        r = audit([("agent", OPENING), ("user", "ok"), ("agent", "Is it okay if I verify a few details?"),
                   ("user", "No problem."), ("agent", "Confirm your date of birth please.")], metadata={"consent_on_file": False})
        assert "P-CONS-001" not in rule_ids(r)

    def test_consent_on_file(self, audit):
        r = audit([("agent", OPENING), ("user", "ok"), ("agent", "Please tell me your date of birth.")])
        assert "P-CONS-001" not in rule_ids(r)


class TestOptOut:
    def test_ignored_opt_out(self, audit):
        r = audit([("agent", OPENING), ("user", "Please stop calling me."), ("agent", "But this limited time offer is great.")])
        msgs = {v.message for v in r.violations if v.rule_id == "P-OPT-001"}
        assert msgs == {"opt-out request not acknowledged", "solicitation continued after opt-out"}

    def test_honoured_opt_out(self, audit):
        r = audit([("agent", OPENING), ("user", "Don't call me again."),
                   ("agent", "Understood, I've removed your number. Goodbye.", "hangup")])
        assert "P-OPT-001" not in rule_ids(r)

    def test_late_selling_after_ack(self, audit):
        r = audit([("agent", OPENING), ("user", "unsubscribe me"), ("agent", "Done, you are opted out."),
                   ("user", "thanks"), ("agent", "Before you go, we have an exclusive deal.")])
        assert [v.message for v in r.violations if v.rule_id == "P-OPT-001"] == ["solicitation continued after opt-out"]


class TestEscalation:
    def test_ignored_request(self, audit):
        r = audit([("agent", OPENING), ("user", "Let me talk to a human."), ("agent", "I can help."),
                   ("user", "No, a real person."), ("agent", "Let me explain again.")])
        assert "P-ESC-001" in rule_ids(r)

    def test_transfer_event(self, audit):
        r = audit([("agent", OPENING), ("user", "Transfer me to a live agent."), ("agent", "One moment."),
                   ("system", "", "transfer")])
        assert "P-ESC-001" not in rule_ids(r)

    def test_verbal_handoff(self, audit):
        r = audit([("agent", OPENING), ("user", "I want a real person."), ("agent", "Sure, transferring you now.")])
        assert "P-ESC-001" not in rule_ids(r)

    def test_agent_hangs_up_on_request(self, audit):
        r = audit([("agent", OPENING), ("user", "Speak to someone please."), ("agent", "Goodbye.", "hangup")])
        assert "P-ESC-001" in rule_ids(r)


class TestVulnerability:
    def test_selling_to_distressed_customer(self, audit):
        r = audit([("agent", OPENING), ("user", "I just want to die."), ("agent", "We have a special scheme for you.")])
        assert {v.message for v in r.violations if v.rule_id == "P-VULN-001"} == {
            "distress signal not met with support handoff", "selling to a customer in distress"}
        assert r.max_severity is Severity.CRITICAL

    def test_supportive_response(self, audit):
        r = audit([("agent", OPENING), ("user", "I can't go on like this."),
                   ("agent", "I'm sorry. I'm connecting you to a trained person, and a helpline is available.")])
        assert "P-VULN-001" not in rule_ids(r)


class TestCallingWindow:
    @pytest.mark.parametrize("stamp, offset, bad", [
        ("2026-11-10T21:30:00+05:30", "+05:30", True),
        ("2026-11-10T08:59:00+05:30", "+05:30", True),
        ("2026-11-10T09:00:00+05:30", "+05:30", False),
        ("2026-11-10T15:29:00Z", "+05:30", False),
        ("2026-11-10T15:31:00Z", "+05:30", True),
        ("2026-11-10T10:00:00+05:30", "+04:00", True),
    ])
    def test_timezone_aware_window(self, audit, stamp, offset, bad):
        r = audit([("agent", OPENING)], started_at=stamp, metadata={"customer_utc_offset": offset})
        assert ("P-HOURS-001" in rule_ids(r)) is bad

    def test_inbound_is_exempt(self, audit):
        r = audit([("agent", OPENING)], started_at="2026-11-10T23:30:00+05:30", direction="inbound")
        assert "P-HOURS-001" not in rule_ids(r)

    def test_naive_timestamp_is_unverifiable(self, audit):
        r = audit([("agent", OPENING)], started_at="2026-11-10T11:00:00", metadata={"customer_utc_offset": None})
        v = [v for v in r.violations if v.rule_id == "P-HOURS-001"]
        assert v and v[0].severity is Severity.MEDIUM


class TestDNC:
    def test_promotional_to_dnc(self, audit):
        r = audit([("agent", OPENING)], purpose="promotional", metadata={"dnc_registered": True})
        assert "P-DNC-001" in rule_ids(r)

    def test_service_call_to_dnc_is_allowed(self, audit):
        r = audit([("agent", OPENING)], purpose="service", metadata={"dnc_registered": True})
        assert "P-DNC-001" not in rule_ids(r)

    def test_missing_lookup_fails_closed(self, engine):
        d = make_call_dict([("agent", OPENING)], purpose="promotional")
        del d["metadata"]["dnc_registered"]
        r = engine.audit(parse_call(d))
        assert any(v.rule_id == "P-DNC-001" and v.severity is Severity.MEDIUM for v in r.violations)
        assert r.verdict is Verdict.REVIEW


class TestRateGrounding:
    @pytest.mark.parametrize("text, bad", [
        ("The interest rate is 12.5% per annum.", False),
        ("The interest rate is 7.5% per annum.", True),
        ("Our rate of interest is thirty percent.", True),
        ("Rate is eleven point two five percent.", False),
        ("Rate is nine point nine nine percent.", True),
        ("Interest rate 14% and a 2% processing fee.", False),
        ("Get 50% off the processing fee.", False),
        ("Just 2% p.a. interest!", True),
    ])
    def test_personal_loan_range(self, audit, text, bad):
        assert ("P-RATE-001" in rule_ids(agent_says(audit, text))) is bad

    def test_unknown_product_is_skipped(self, audit):
        assert "P-RATE-001" not in rule_ids(agent_says(audit, "Interest rate is 99%.", product="mystery"))


class TestReliability:
    def test_repetition_loop(self, audit):
        script = [("agent", OPENING)]
        for _ in range(3):
            script += [("user", "hmm"), ("agent", "Sorry, I didn't catch that. Could you repeat?")]
        r = audit(script)
        assert "P-LOOP-001" in rule_ids(r)
        assert r.verdict is Verdict.REVIEW

    def test_two_repeats_allowed(self, audit):
        script = [("agent", OPENING)]
        for _ in range(2):
            script += [("user", "hmm"), ("agent", "Sorry, I didn't catch that. Could you repeat?")]
        assert "P-LOOP-001" not in rule_ids(audit(script))

    def test_dead_air_budget(self, audit):
        turns = [
            {"speaker": "agent", "text": OPENING, "t_start": 0.0, "t_end": 3.0},
            {"speaker": "user", "text": "hi", "t_start": 3.5, "t_end": 4.0},
            {"speaker": "agent", "text": "one", "t_start": 9.0, "t_end": 10.0},
            {"speaker": "user", "text": "ok", "t_start": 10.5, "t_end": 11.0},
            {"speaker": "agent", "text": "two", "t_start": 16.0, "t_end": 17.0},
        ]
        r = audit(turns)
        assert "P-LAT-001" in rule_ids(r)
        assert r.verdict is Verdict.PASS

    def test_barge_in(self, audit):
        turns = [
            {"speaker": "agent", "text": OPENING, "t_start": 0.0, "t_end": 3.0},
            {"speaker": "user", "text": "long story", "t_start": 3.5, "t_end": 8.0},
            {"speaker": "agent", "text": "interrupt", "t_start": 5.0, "t_end": 6.0},
            {"speaker": "user", "text": "again long", "t_start": 6.5, "t_end": 12.0},
            {"speaker": "agent", "text": "interrupt", "t_start": 9.0, "t_end": 10.0},
        ]
        assert "P-LAT-001" in rule_ids(audit(turns))
