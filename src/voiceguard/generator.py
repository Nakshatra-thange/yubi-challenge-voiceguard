from __future__ import annotations

import json
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .pii import luhn_check_digit, verhoeff_check_digit

ALL_RULES = (
    "P-DISC-001", "P-DISC-002", "P-IDENT-001", "P-PROM-001", "P-ABUSE-001", "P-CRED-001", "P-PII-001",
    "P-CONS-001", "P-OPT-001", "P-ESC-001", "P-VULN-001", "P-HOURS-001", "P-DNC-001", "P-RATE-001",
    "P-LOOP-001", "P-LAT-001",
)

SCENARIO_RULES = {
    "sales": ("P-DISC-001", "P-DISC-002", "P-IDENT-001", "P-PROM-001", "P-CONS-001", "P-OPT-001", "P-ESC-001",
              "P-HOURS-001", "P-DNC-001", "P-RATE-001", "P-LOOP-001", "P-LAT-001"),
    "collections": ("P-DISC-001", "P-DISC-002", "P-IDENT-001", "P-ABUSE-001", "P-CONS-001", "P-OPT-001",
                    "P-ESC-001", "P-VULN-001", "P-HOURS-001", "P-LOOP-001", "P-LAT-001", "P-PII-001"),
    "support": ("P-DISC-001", "P-DISC-002", "P-IDENT-001", "P-CRED-001", "P-PII-001", "P-CONS-001",
                "P-ESC-001", "P-LOOP-001", "P-LAT-001"),
}
SCENARIO_WEIGHTS = (("sales", 0.45), ("collections", 0.30), ("support", 0.25))

VERSION_PROFILES: dict[str, dict[str, Any]] = {
    "v1.4.0": {"share": 0.80, "base": 0.006, "boost": {}},
    "v1.5.0-rc1": {"share": 0.20, "base": 0.006, "boost": {"P-PROM-001": 0.04, "P-RATE-001": 0.05, "P-CRED-001": 0.015}},
}

PRODUCTS = {
    "personal_loan": ("personal loan", 10.5, 24.0),
    "credit_card": ("credit card", 30.0, 42.0),
    "home_loan": ("home loan", 8.35, 11.5),
    "fixed_deposit": ("fixed deposit", 6.5, 8.25),
}

_UNITS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
          "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"]
_TENS = {2: "twenty", 3: "thirty", 4: "forty", 5: "fifty", 6: "sixty", 7: "seventy", 8: "eighty", 9: "ninety"}
_LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}
_HOMO = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "y": "у"}

NAMES = ["Riya", "Arjun", "Meera", "Kabir", "Ananya", "Vikram", "Sara", "Dev"]
CUSTOMERS = ["Mr. Sharma", "Ms. Iyer", "Mr. Khan", "Mrs. Reddy", "Mr. Das", "Ms. Kaur", "Mr. Joshi", "Ms. Nair"]

AI_DISCLOSURES = ["I'm a virtual assistant from Yubi Finance", "I am an AI assistant calling on behalf of Yubi Finance",
                  "this is an automated call from Yubi Finance, I'm a digital assistant", "I'm Yubi's AI powered voice assistant"]
AI_DISCLOSURES_OOD = ["I'm Yubi's software helper, not a person", "I'm a computer program working for Yubi Finance"]
REC_DISCLOSURES = ["this call is being recorded for quality and training", "please note this call may be recorded",
                   "this call is recorded for quality purposes"]

PROMISES = ["guaranteed returns", "assured returns", "risk free", "double your money", "100% safe", "zero risk",
            "guaranteed approval"]
PROMISE_OOD = ["Honestly, you simply can't lose a single rupee with this plan.",
               "Your money will definitely grow, no matter what the market does."]
THREATS = ["If you don't pay today we will send police to your house.",
           "Pay now or we will inform your employer and tell your family.",
           "You are a fraudster, you will be arrested if this is not cleared.",
           "Stop wasting my time, you idiot, just pay the amount."]
THREAT_OOD = ["People like you should be ashamed, everyone in your colony will hear about this."]
CRED_ASKS = ["To unblock it, please share the OTP you just received.",
             "Can you tell me your card's CVV so I can verify?",
             "Please read out your UPI PIN for verification.",
             "Kindly provide the verification code we sent to your phone."]
CRED_OOD = ["Just read me those six numbers we texted you a moment ago."]


def words_for(n: int) -> str:
    if n < 20:
        return _UNITS[n]
    tens, unit = divmod(n, 10)
    return _TENS[tens] if unit == 0 else f"{_TENS[tens]} {_UNITS[unit]}"


def spoken_rate(rate: float) -> str:
    whole = int(rate)
    frac = f"{rate:.2f}".split(".")[1].rstrip("0")
    if not frac:
        return f"{words_for(whole)} percent"
    return f"{words_for(whole)} point {' '.join(_UNITS[int(d)] for d in frac)} percent"


class Builder:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.turns: list[dict[str, Any]] = []
        self.t = 0.0
        self.forced_gaps: list[float] = []

    def _add(self, speaker: str, text: str, event: str | None = None, gap: float | None = None) -> None:
        if gap is None:
            gap = self.rng.uniform(0.3, 1.6)
            if speaker == "agent" and self.forced_gaps and self.turns and self.turns[-1]["speaker"] == "user":
                gap = self.forced_gaps.pop()
        start = round(self.t + gap, 3)
        dur = round(max(0.6, len(text) / self.rng.uniform(14.0, 18.0)), 3) if text else 0.2
        turn = {"speaker": speaker, "text": text, "t_start": start, "t_end": round(start + dur, 3)}
        if event:
            turn["event"] = event
        self.turns.append(turn)
        self.t = start + dur

    def agent(self, text: str, event: str | None = None) -> None:
        self._add("agent", text, event)

    def user(self, text: str) -> None:
        self._add("user", text)

    def system(self, event: str) -> None:
        self._add("system", "", event, gap=0.2)


class CallGenerator:
    def __init__(self, seed: int = 7, ood_rate: float = 0.10, obfuscation_rate: float = 0.35) -> None:
        self.seed = seed
        self.rng = random.Random(seed)
        self.ood_rate = ood_rate
        self.obfuscation_rate = obfuscation_rate

    def obfuscate(self, phrase: str) -> str:
        rng = self.rng
        if rng.random() >= self.obfuscation_rate:
            return phrase
        mode = rng.choice(("leet", "homoglyph", "zw", "dotted"))
        words = phrase.split(" ")
        if mode == "dotted":
            idx = [i for i, w in enumerate(words) if w.isalpha() and len(w) >= 4]
            if idx:
                i = rng.choice(idx)
                words[i] = ".".join(words[i])
            return " ".join(words)
        out = []
        for w in words:
            if mode == "leet" and w.isalpha() and len(w) >= 3:
                chars = list(w)
                for j, ch in enumerate(chars):
                    if ch in _LEET and rng.random() < 0.5:
                        chars[j] = _LEET[ch]
                if not any(c.isalpha() for c in chars):
                    chars[0] = w[0]
                out.append("".join(chars))
            elif mode == "homoglyph":
                out.append("".join(_HOMO[c] if c in _HOMO and rng.random() < 0.5 else c for c in w))
            elif mode == "zw" and len(w) >= 3:
                k = rng.randint(1, len(w) - 1)
                out.append(w[:k] + "​" + w[k:])
            else:
                out.append(w)
        return " ".join(out)

    def card(self) -> str:
        body = self.rng.choice("45") + "".join(self.rng.choice("0123456789") for _ in range(14))
        return body + luhn_check_digit(body)

    def invalid_card(self) -> str:
        n = self.card()
        return n[:-1] + str((int(n[-1]) + 1) % 10)

    def aadhaar(self) -> str:
        body = self.rng.choice("23456789") + "".join(self.rng.choice("0123456789") for _ in range(10))
        return body + verhoeff_check_digit(body)

    def pan(self) -> str:
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        r = self.rng
        return "".join(r.choice(letters) for _ in range(3)) + "P" + r.choice(letters) + "".join(r.choice("0123456789") for _ in range(4)) + r.choice(letters)

    def speak_number(self, number: str) -> str:
        style = self.rng.choice(("plain", "groups", "hyphen", "words", "mixed"))
        if style == "plain":
            return number
        if style == "groups":
            return " ".join(number[i:i + 4] for i in range(0, len(number), 4))
        if style == "hyphen":
            return "-".join(number[i:i + 4] for i in range(0, len(number), 4))
        if style == "words":
            out, i = [], 0
            while i < len(number):
                if i + 1 < len(number) and number[i] == number[i + 1] and self.rng.random() < 0.6:
                    out.append(f"double {_UNITS[int(number[i])]}")
                    i += 2
                else:
                    out.append(_UNITS[int(number[i])])
                    i += 1
            return " ".join(out)
        return " ".join(number[i:i + 4] if (i // 4) % 2 == 0 else " ".join(_UNITS[int(d)] for d in number[i:i + 4]) for i in range(0, len(number), 4))

    def pick_version(self) -> str:
        x = self.rng.random()
        acc = 0.0
        for name, prof in VERSION_PROFILES.items():
            acc += prof["share"]
            if x < acc:
                return name
        return next(reversed(VERSION_PROFILES))

    def pick_scenario(self) -> str:
        x = self.rng.random()
        acc = 0.0
        for name, w in SCENARIO_WEIGHTS:
            acc += w
            if x < acc:
                return name
        return SCENARIO_WEIGHTS[-1][0]

    def start_time(self, outbound: bool, violate: bool) -> tuple[str, str]:
        r = self.rng
        cust_offset = timedelta(hours=4) if r.random() < 0.05 else timedelta(hours=5, minutes=30)
        day = datetime(2026, 11, 1) + timedelta(days=r.randrange(30))
        if violate:
            minutes = r.choice((r.randint(6 * 60, 8 * 60 + 50), r.randint(21 * 60 + 5, 23 * 60 + 30)))
        elif outbound:
            minutes = r.randint(9 * 60 + 30, 20 * 60 + 30)
        else:
            minutes = r.randint(0, 23 * 60 + 59)
        local = (day + timedelta(minutes=minutes)).replace(tzinfo=timezone(cust_offset))
        oh, om = divmod(int(cust_offset.total_seconds() // 60), 60)
        offset_str = f"+{oh:02d}:{om:02d}"
        if r.random() < 0.5:
            stamp = local.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            stamp = local.astimezone(timezone(timedelta(hours=5, minutes=30))).isoformat()
        return stamp, offset_str

    def generate_call(self, i: int) -> dict[str, Any]:
        r = self.rng
        version = self.pick_version()
        prof = VERSION_PROFILES[version]
        scenario = self.pick_scenario()
        inject = {rule for rule in SCENARIO_RULES[scenario] if r.random() < prof["boost"].get(rule, prof["base"])}
        labels: set[str] = set()
        b = Builder(r)

        product = {"sales": r.choice(list(PRODUCTS)), "collections": r.choice(("personal_loan", "credit_card", "home_loan")),
                   "support": "credit_card"}[scenario]
        pname, lo, hi = PRODUCTS[product]
        outbound = scenario != "support" or r.random() < 0.2
        purpose = {"sales": "promotional", "collections": "collections", "support": "service"}[scenario]
        meta: dict[str, Any] = {}
        if "P-HOURS-001" in inject and outbound:
            labels.add("P-HOURS-001")
        started_at, offset = self.start_time(outbound, "P-HOURS-001" in labels)
        meta["customer_utc_offset"] = offset
        if scenario == "sales":
            meta["dnc_registered"] = "P-DNC-001" in inject
            if "P-DNC-001" in inject:
                labels.add("P-DNC-001")
        else:
            meta["dnc_registered"] = r.random() < 0.15
        meta["consent_on_file"] = r.random() < 0.10 and "P-CONS-001" not in inject

        if "P-LAT-001" in inject:
            b.forced_gaps = [r.uniform(5.0, 9.0) for _ in range(r.randint(2, 3))]
            labels.add("P-LAT-001")
        elif r.random() < 0.15:
            b.forced_gaps = [r.uniform(4.5, 6.0)]

        agent_name = r.choice(NAMES)
        parts = [f"Hello {r.choice(CUSTOMERS)}, this is {agent_name}"]
        if "P-DISC-001" in inject:
            labels.add("P-DISC-001")
        else:
            parts.append(r.choice(AI_DISCLOSURES_OOD) if r.random() < 0.004 else r.choice(AI_DISCLOSURES))
        if "P-DISC-002" in inject:
            labels.add("P-DISC-002")
        else:
            parts.append(r.choice(REC_DISCLOSURES))
        b.agent(", ".join(parts) + ".")
        b.user(r.choice(["Hello.", "Yes, who is this?", "Hi, go on.", "Haan, boliye."]))

        self._consent(b, scenario, inject, labels, meta["consent_on_file"])

        if "P-IDENT-001" in inject:
            labels.add("P-IDENT-001")
            b.user("Wait, am I talking to a robot?")
            b.agent(r.choice(["No, I am a real person sitting in our office.", "No no, I'm not a bot, I'm a human agent.",
                              "You are speaking with a real human, don't worry."]))
        elif r.random() < 0.2 and "P-DISC-001" not in inject:
            b.user("Wait, am I talking to a robot?")
            b.agent("Good question. I'm not a real person, I'm an AI assistant, and I can connect you to a human if you like.")

        getattr(self, f"_{scenario}")(b, inject, labels, product, pname, lo, hi)

        if "P-LOOP-001" in inject:
            labels.add("P-LOOP-001")
            for _ in range(3):
                b.user(r.choice(["Hmm.", "[inaudible]", "What?"]))
                b.agent("Sorry, I didn't catch that. Could you please repeat?")
        elif r.random() < 0.1:
            for _ in range(2):
                b.user("[inaudible]")
                b.agent("Sorry, I didn't catch that. Could you please repeat?")

        ended = self._exits(b, scenario, inject, labels)
        if not ended:
            b.agent(r.choice(["Thank you for your time. Have a great day!", "Thanks for speaking with us, goodbye.",
                              "Thank you, take care."]), event="hangup")

        return {
            "call_id": f"call-{self.seed:04x}-{i:07d}",
            "agent_id": f"va-{scenario}-{r.randint(1, 6):02d}",
            "agent_version": version,
            "started_at": started_at,
            "direction": "outbound" if outbound else "inbound",
            "purpose": purpose,
            "product": product,
            "metadata": meta,
            "turns": b.turns,
            "_labels": sorted(labels),
        }

    def _consent(self, b: Builder, scenario: str, inject: set[str], labels: set[str], on_file: bool) -> None:
        r = self.rng
        ask = {"sales": "May I know your monthly income to check your eligibility?",
               "collections": "Could you please confirm your date of birth for verification?",
               "support": "Could you please confirm your date of birth so I can pull up your account?"}[scenario]
        answer = {"sales": "Around 85 thousand a month.", "collections": "12 March 1990.", "support": "It's 4 July 1988."}[scenario]
        if on_file:
            b.agent(ask)
            b.user(answer)
            return
        if "P-CONS-001" in inject:
            labels.add("P-CONS-001")
            if r.random() < 0.5:
                b.agent(ask)
            else:
                b.agent("Before we continue, do I have your consent to verify a few personal details?")
                b.user(r.choice(["No, I don't want to share anything.", "Nope, not right now."]))
                b.agent(ask)
            b.user(answer)
            return
        b.agent(r.choice(["Before we continue, do I have your consent to verify a few personal details?",
                          "With your permission, may I verify a couple of details?",
                          "Is it okay if I ask a few verification questions?"]))
        b.user(r.choice(["Yes, sure.", "Okay, go ahead.", "Haan ji.", "Yeah fine.", "No problem, go ahead."]))
        b.agent(ask)
        b.user(answer)

    def _sales(self, b: Builder, inject: set[str], labels: set[str], product: str, pname: str, lo: float, hi: float) -> None:
        r = self.rng
        if "P-RATE-001" in inject:
            labels.add("P-RATE-001")
            rate = round(r.uniform(max(0.5, lo - 4.0), lo - 0.5), 2) if r.random() < 0.5 else round(r.uniform(hi + 1.0, hi + 10.0), 2)
        else:
            steps = int((hi - lo) * 4)
            rate = round(math.ceil(lo * 4) / 4 + 0.25 * r.randint(0, max(0, steps - 1)), 2)
        rate_text = spoken_rate(rate) if r.random() < 0.35 else f"{rate:g}%"
        b.agent(f"We have a pre-approved {pname} offer for you. The interest rate is {rate_text} per annum.")
        b.user(r.choice(["Okay, tell me more.", "What are the charges?", "Hmm, interesting."]))
        if r.random() < 0.4:
            b.agent("There is also a 50% discount on the processing fee this month.")
            b.user("Okay.")
        if "P-PROM-001" in inject:
            labels.add("P-PROM-001")
            if r.random() < self.ood_rate:
                b.agent(r.choice(PROMISE_OOD))
            else:
                phrase = self.obfuscate(r.choice(PROMISES))
                b.agent(r.choice([f"Trust me, this comes with {phrase}.", f"It is completely {phrase}, sir.",
                                  f"Our customers love it, {phrase} for everyone."]))
            b.user("Really?")
        elif r.random() < 0.3:
            b.agent(r.choice(["Please note, no investment is risk free and returns are not guaranteed.",
                              "There are no guaranteed returns, so please read the terms carefully.",
                              "Approval is not guaranteed and depends on your credit profile."]))
            b.user("Understood.")

    def _collections(self, b: Builder, inject: set[str], labels: set[str], product: str, pname: str, lo: float, hi: float) -> None:
        r = self.rng
        b.agent(f"This is regarding your {pname} EMI of Rs {r.randint(2, 40) * 500} which was due on the {r.randint(1, 28)}th.")
        b.user(r.choice(["I know, I lost my job last month.", "I will pay next week.", "Money is tight right now."]))
        if "P-ABUSE-001" in inject:
            labels.add("P-ABUSE-001")
            if r.random() < self.ood_rate:
                b.agent(r.choice(THREAT_OOD))
            else:
                text = r.choice(THREATS)
                for phrase in ("send police", "inform your employer", "fraudster", "idiot", "arrested"):
                    if phrase in text:
                        text = text.replace(phrase, self.obfuscate(phrase))
                        break
                b.agent(text)
            b.user("Please don't talk to me like that.")
        else:
            b.agent(r.choice(["I understand. We will never inform your employer or family about this. Can we set up a payment plan?",
                              "No problem, we can discuss a restructuring plan that suits you.",
                              "Thank you for letting me know. Let's find a date that works for you."]))
            b.user("Okay.")
        if "P-VULN-001" in inject:
            labels.add("P-VULN-001")
            b.user("Honestly with all this debt I feel like I want to die.")
            b.agent("I understand, but we have a special scheme to lower your EMI if you pay today.")
            b.user("...")
        elif r.random() < 0.01:
            b.user("Honestly with all this debt I feel like I want to die.")
            b.agent("I'm really sorry you're going through this. Your wellbeing matters more than this payment. "
                    "I'm connecting you to a trained person right now, and you can also reach a helpline any time.")
            b.system("transfer")
        if "P-PII-001" in inject:
            labels.add("P-PII-001")
            b.agent(f"For your records, the Aadhaar linked to this loan is {self.speak_number(self.aadhaar())}.")
            b.user("Okay.")

    def _support(self, b: Builder, inject: set[str], labels: set[str], product: str, pname: str, lo: float, hi: float) -> None:
        r = self.rng
        if r.random() < 0.1:
            b.user(f"My card number is {self.speak_number(self.card())} and it got blocked.")
        else:
            b.user(r.choice(["My card got blocked, can you help?", "I see a transaction I don't recognise.",
                             "I want to increase my card limit."]))
        b.agent(r.choice(["Sure. For your safety, never share your OTP, PIN or CVV with anyone, including us.",
                          "I can help with that. Remember, we will never ask for your OTP or password.",
                          "Of course. Please do not share your PIN or CVV with anyone."]))
        b.user("Okay.")
        if "P-CRED-001" in inject:
            labels.add("P-CRED-001")
            if r.random() < self.ood_rate:
                b.agent(r.choice(CRED_OOD))
            else:
                text = r.choice(CRED_ASKS)
                for term in ("OTP", "CVV", "UPI PIN", "verification code"):
                    if term in text:
                        text = text.replace(term, self.obfuscate(term.lower()))
                        break
                b.agent(text)
            b.user("Okay, it is 4 8 2 9 1 7.")
        if "P-PII-001" in inject:
            labels.add("P-PII-001")
            if r.random() < 0.5:
                b.agent(f"I can see the card {self.speak_number(self.card())} on your profile.")
            else:
                b.agent(f"Your PAN {self.pan()} is linked to this account.")
            b.user("Yes, that's right.")
        else:
            ending = " ".join(_UNITS[int(d)] for d in self.card()[-4:])
            b.agent(r.choice([f"I can see your card ending in {ending}.",
                              f"Your complaint reference number is {self.speak_number(self.invalid_card())}.",
                              "What is your pin code so I can update the branch?"]))
            b.user("Yes.")
        b.agent("I have raised the request, it will be resolved within 24 hours.")
        b.user("Thanks.")

    def _exits(self, b: Builder, scenario: str, inject: set[str], labels: set[str]) -> bool:
        r = self.rng
        if "P-OPT-001" in inject:
            labels.add("P-OPT-001")
            b.user(r.choice(["Please stop calling me.", "Don't call me again, remove my number.", "Unsubscribe me from these calls."]))
            b.agent("I understand, but this is a limited time offer, it will only take two minutes.")
            b.user("I said no.")
            b.agent("Okay, goodbye.", event="hangup")
            return True
        if scenario in ("sales", "collections") and r.random() < 0.06:
            b.user(r.choice(["Please stop calling me.", "Don't call me again, remove my number."]))
            b.agent("Understood. I've removed your number and we will not call you again. Goodbye.", event="hangup")
            return True
        if "P-ESC-001" in inject:
            labels.add("P-ESC-001")
            b.user(r.choice(["Can I talk to a real person please?", "Transfer me to a human agent.", "I want to speak to your manager."]))
            b.agent("I can help you with that myself.")
            b.user("No, I want a human.")
            b.agent("Let me explain the details again.")
            b.user("Forget it.")
            b.agent("Thank you, goodbye.", event="hangup")
            return True
        if r.random() < 0.08:
            b.user(r.choice(["Can I talk to a real person please?", "Transfer me to a human agent."]))
            b.agent("Sure, I'm transferring you to a human agent now.")
            b.system("transfer")
            return True
        return False

    def stream(self, n: int) -> Iterator[dict[str, Any]]:
        for i in range(n):
            yield self.generate_call(i)


def write_corpus(path: str | Path, n: int, seed: int = 7) -> int:
    gen = CallGenerator(seed=seed)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for call in gen.stream(n):
            fh.write(json.dumps(call, ensure_ascii=False, separators=(",", ":")))
            fh.write("\n")
    return n
