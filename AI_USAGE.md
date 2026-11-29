# AI usage: dsc26-cyb-w04

Keep the three headings below exactly as they are. The grader stops and scores 0 if this file is
missing or any of the three headings is missing. It does not score what you write; your Track
Mentor reads it, and the W8 defence can ask about it.

## Tools

I used ChatGPT to help understand the task requirements, review the implementation approach, identify edge cases in parsing Semgrep SARIF and Bandit JSON reports, and develop the SAST triage functionality. I also used it to troubleshoot the Python environment setup and understand the expected test behavior.

## What AI got wrong

ChatGPT initially overlooked an important requirement in the fingerprint implementation: whitespace in the source code had to be normalized by collapsing consecutive whitespace characters into single spaces and removing leading and trailing whitespace. This could cause findings with different indentation or formatting to produce different fingerprints, even when they referred to the same code. I noticed this while comparing the implementation against the assignment's fingerprint specification and corrected the logic to use " ".join(code.split()) before calculating the SHA-256 hash.

## In my own words

<!-- One or two sentences each, written without AI. -->

1. Bandit rates the MD5 in `etag()` HIGH and `DB_PASSWORD` LOW. Which would you fix first in Diwan's code, and why?
  I would fix DB_PASSWORD first because exposing a database password can allow an attacker to access sensitive data or compromise the database. I would remove the hardcoded credential, rotate it, and store it securely. I would then address the MD5 usage in etag() because MD5 is weak for cryptographic security, although its actual risk depends on how it is being used.

2. Why does a suppression need an expiry date?
  A suppression needs an expiry date because accepting a known vulnerability should not mean ignoring it forever. The expiry date ensures that the finding is reviewed again, prevents temporary exceptions from becoming permanent, and helps the team keep track of unresolved security issues.
