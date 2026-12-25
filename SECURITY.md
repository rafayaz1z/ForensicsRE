# Security

## Report a problem privately

Please do **not** open a public issue for a security problem. Write to:

**rafay.aziz3612@gmail.com**

Please say:

- which version (`python run.py --version`) and which system you use,
- what happens, and the steps or a small file that shows it,
- what an attacker could do with it.

Do not send real evidence, real malware or anybody's private data. A small made-up file is best.

We are a small student project. We try to answer within 14 days, and we tell you when it is fixed. Please give us that time before you
write about it in public.

## What counts

ForensicsRE reads files that may be hostile. We want to know about:

- a file that makes the tool run something, write outside the case folder, or hang or crash,
- a way to reach the local web page from another computer or another web site,
- a way to change the custody log that `custody verify` does not notice (known limit: somebody who can write the whole log again can make a
  new one, gap G42),
- text from evidence that becomes active in a report, a CSV file, the terminal or the web page.

## Supported versions

Only the newest release gets fixes.
