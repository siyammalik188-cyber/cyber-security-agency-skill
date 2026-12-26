# Cyber Security Agency skill

Helps an AI assistant do defensive security work with clear permission limits.

## Set up

- **AI tool that supports Agent Skills:** unzip, and put the `cyber-security-agency` folder in its skills folder.
- **Coding agent without skills:** put the folder in your project and say: "Read cyber-security-agency/SKILL.md and follow it."
- **Chat-only AI:** paste `PROMPT.md` as the first message or custom instruction. It cannot run the tools.

The tools need Python 3.9 or newer and nothing else.

## Try it

- "Check this folder of code for security problems."
- "Is this email a scam?" (give it the `.eml` file)
- "Someone may have got into my server. Here is the login log."
- "Remove passwords from this file before I share it."

## Check the install

    python -m unittest discover -s scripts

## Limits

These are first checks, not a full audit. An AI can ignore written rules, so limit its network access and accounts. Permission to test comes only from the system owner. A person must review reports.
