# Behavioral Interview Prep

These questions assess collaboration, judgment, learning, and handling failure. Use STAR (Situation, Task, Action, Result) for each — about 90 seconds. Practise out loud with a timer.

---

## 1. "Tell me about a time you disagreed with a team member about a technical approach. How did you resolve it?"

**What they're probing:** can you disagree constructively? Do you prioritize correctness over ego? Can you be persuaded?

**Model skeleton:**
- Situation: we had two approaches — X (my preference) and Y (theirs). Stakes were real (performance, FP rate, timeline).
- Task: choose one and ship.
- Action: I wrote up the trade-offs concretely (not "X is better" but "X gives us Z% lower FPs, Y ships 2 weeks faster"). We reviewed together. I asked clarifying questions about Y rather than attacking it. We found a third way (or I was convinced, or we agreed to test both).
- Result: we shipped the right thing. Relationship stronger because the disagreement was about the work, not us. I changed my mind on one point.
- Lesson: write down the criteria before arguing. It turns a debate into a checklist.

**What NOT to say:** "I was right, they were wrong, I won." That signals you can't collaborate.

---

## 2. "Describe a production incident caused by something you built or shipped. What happened and what did you learn?"

**What they're probing:** ownership of failure, operational maturity, learning from mistakes.

**Model skeleton:**
- Situation: I wrote/shipped X (a rule, a sensor change, a config). It passed testing. In production, it caused Y (false blocks, performance degradation, event loss).
- Task: stop the bleeding, understand root cause, fix it, prevent recurrence.
- Action: reverted immediately (or disabled). Investigated: why didn't testing catch it? Wrote a postmortem. Added a test case (or monitoring, or canary stage).
- Result: fixed within N hours. No repeat. The testing gap is now covered.
- Lesson: test in production-like environments. Canary deployments would have caught it. Or: my mental model of the system was wrong in this specific way, and here's how I corrected it.

**What NOT to say:** "It wasn't my fault" or "the tests should have caught it." Own it fully.

---

## 3. "Tell me about a project where you had to learn something completely new to complete it."

**What they're probing:** learning agility, intellectual curiosity, comfort with ambiguity.

**Model skeleton:**
- Situation: I needed to do X (build a kernel driver, reverse a new obfuscator, write a detection for a technique I'd never seen). I had zero experience with the core technology.
- Task: get competent enough to ship in N weeks.
- Action: I found the authoritative sources (Windows Internals book, the NT kernel source leaks/references, public research). I built a minimal working example first — "hello world" in the new domain — then iterated. I asked a colleague who knew it for a 30-minute primer. I accepted that version 1 would be rough and improved it.
- Result: shipped on time. The thing worked. I kept learning afterward and became the team's point person on that area.
- Lesson: the fastest way to learn a new technical domain is to build something small in it immediately, not to read everything first.

**What NOT to say:** "I already knew it" or "I just googled it." Show the process.

---

## 4. "How do you handle a situation where you're given ambiguous or incomplete requirements?"

**What they're probing:** initiative, judgment under uncertainty, knowing when to ask vs when to decide.

**Model skeleton:**
- Situation: I was asked to "improve detection of X" or "build a protection for Y" with no specifics — no target FP rate, no technique list, no success criteria.
- Task: turn ambiguity into a concrete plan.
- Action: I defined the scope myself by researching what's currently detected and what's not (the gap). I proposed a specific metric (coverage of technique variants, or FP rate target). I wrote a 1-page design and sent it for feedback: "Here's what I think we should build and why. Does this match what you had in mind?" That forced the conversation.
- Result: we aligned quickly once there was something concrete to react to. The project shipped.
- Lesson: don't ask "what do you want?" — propose something and let them correct it. A rough proposal is faster than a perfect question.

**What NOT to say:** "I just figured it out on my own without telling anyone." That's cowboy engineering.

---

## 5. "Describe a time you had to balance speed and quality. What did you sacrifice and why?"

**What they're probing:** engineering judgment, understanding of trade-offs, ability to communicate them.

**Model skeleton:**
- Situation: we had a deadline (a new attack technique in the wild, a product release, a customer escalation). The thorough solution would take X weeks; we had Y days.
- Task: ship something useful without creating a mess.
- Action: I scoped a minimal viable protection — catch the most common variant, accept lower coverage, document what we're not catching. I made the trade-off explicit to stakeholders: "We can block the top 3 variants by Friday. The other 5 will need a follow-up in the next sprint." I designed the minimal version so it could be extended, not rewritten.
- Result: we shipped on time and caught the active attacks. The follow-up shipped 3 weeks later and covered the rest.
- Lesson: perfect is the enemy of deployed. Ship the 80% solution, document the gaps, and schedule the rest. Don't let perfect block good.

**What NOT to say:** "I always ship high quality no matter what." That's unrealistic.

---

## 6. "How do you stay current with attacker techniques and detection research?"

**What they're probing:** genuine curiosity, habits, intellectual self-sufficiency.

**Model skeleton:**
- I follow specific researchers and labs: the vendor's research team (obviously), SpecterOps, @TheRealWover, @_EthicalChaos_, James Forshaw's blog, the Google Project Zero posts on Windows.
- I read conference proceedings: Black Hat, DEF CON, OffensiveCon, BlueHat, REcon. I skim abstracts, read the papers that hit my area.
- I set up RSS/email alerts for keywords (BYOVD, ETW, call stacks, kernel callbacks).
- I do hands-on work: reproduce a technique from a blog post, reverse a sample from malware bazaar, contribute to open-source detection rules.
- I have a habit: Saturday morning, I read one paper or blog post and build something small from it (a detection rule, a Ghidra script, a proof of concept).
- The point: it's not passive. You learn detection by writing detections.

**What NOT to say:** "I read Twitter" without specifics.

---

## 7. "Tell me about a time you had to convince a senior stakeholder of something they initially disagreed with."

**What they're probing:** influence without authority, communication, data-driven persuasion.

**Model skeleton:**
- Situation: I believed we should (change an approach, invest in a detection, rewrite a component). A manager or senior engineer disagreed — they had valid concerns (schedule, risk, competing priorities).
- Task: make the case.
- Action: I didn't argue — I gathered data. I built a small prototype or ran a measurement (FP rate before/after, coverage gain, performance cost). I presented the numbers: "If we do X, we catch N more attacks per week with an FP increase of M. Here's the prototype; it took 3 days." I addressed their specific concern head-on and showed it wasn't as bad as feared.
- Result: they agreed (or we reached a compromise). The data did the persuading.
- Lesson: opinions lose to evidence. Build the evidence first.

**What NOT to say:** "I kept arguing until they gave up."

---

## 8. "What's the hardest bug or false positive you've ever tracked down?"

**What they're probing:** debugging tenacity, systems thinking, root-cause analysis over symptom-fixing.

**Model skeleton:**
- Situation: a rule was firing on legitimate software (or a sensor was crashing, or an enrichment was wrong). The symptoms made no sense at first.
- Task: find root cause.
- Action: I didn't just add an exclusion. I traced the full event chain: what process, what parent, what DLL, what call stack, what happened before this event? I reproduced it locally. I instrumented the code path (or added debug logging). I ruled out hypotheses one by one: not the signature check, not the path matching, not a race condition — it was [specific thing].
- Result: I fixed the root cause, not the symptom. The fix prevented a whole class of similar FPs. I documented it so the next person sees the pitfall.
- Lesson: trust the evidence, not your first theory. The bug is never where you first look.

---

## Prepare your own STAR story

Fill this in and practise it out loud twice. This is your go-to "tell me about a project" answer — 90 seconds.

**Situation:** ______________________________________________

**Task:** ______________________________________________

**Action:** ______________________________________________

**Result:** ______________________________________________

**Trade-off I made:** ______________________________________________

**What I'd do differently:** ______________________________________________

---

## Questions that may come up

| Question | Key thing to show |
|---|---|
| "Why the vendor?" | You've read their public research. Name a specific blog post or tool that impressed you |
| "Where do you see detection engineering going in 3 years?" | Post-CrowdStrike: more out of kernel. CET adoption. AI/ML on endpoint. Open detection rules as norm |
| "What's your ideal role?" | Detection engineering OR sensor development OR research — pick one and say why |
| "How do you handle on-call?" | You've done it. You triage by impact, you communicate, you write postmortems |
| "Tell me about a time you mentored someone." | Specific person, what they learned, what you learned from teaching |
