# Project records (CISC 545)

Supporting records for the final report. The code itself is in the folders at the repository root (see the report, Appendix A).

| File | What it is |
|---|---|
| `JOURNAL.md` | Debug journal by date: symptom, cause, how it was found, fix, and whether the fix was confirmed. Also the attack and defense evidence for each weakness W1–W16. |
| `AI_PROMPT_LOG.md` | Chronological prompt history P01–P08 (tool, model, date, prompt, result, findings). |
| `AI_PROMPTS_P06_P07.md` | The two AI v1 prompts in full, with the agents' final reports word for word and the measured time, tool calls and tokens. |
| `HUMAN_VS_AI.md` | Side-by-side comparison of the human and AI code: size, effort, audit findings A1–A10 applied to both, attack results. |
| `V1_DESIGN.md` | The v1 security design written before v1 was coded (some parts, such as TLS and E2EE, were not implemented; see the report, Section IX). |

`JOURNAL.md` and `AI_PROMPT_LOG.md` were partly written in Vietnamese during the project and were translated into English on Dec 11 for submission; each file says which parts are verbatim. In `AI_PROMPTS_P06_P07.md`, local machine paths were shortened to `<project folder>`; nothing else was changed.

Test scripts and request files referred to in these records are in `../tests/`.
