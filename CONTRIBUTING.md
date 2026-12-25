# Contributing to ForensicsRE

Thank you for helping. This page says how to build, test and send a change.

## Build and run

There is nothing to build. You need Python 3.12 or newer and nothing else: the tool uses only the standard library.

```
python run.py --help
```

On Windows, `py -3.14 run.py --help` is the safer form, because plain `python` may open the Microsoft Store.

## Test

```
python -m unittest discover -s tests
```

- Run the whole suite before you send a change, on Windows and on Linux if you can. It takes about 10 to 30 minutes.
- **Tests first:** write a test that fails, then the change that makes it pass. A bug fix starts with a test that shows the bug.
- Some tests are skipped when a lab file or a tool such as `bash` is missing. A skip is fine; a failure is not.
- Tests must never need the internet, and must never run the files they read.

## The honesty rules

These rules matter more than any feature. A change that breaks one is not merged.

1. Evidence is never changed. Work on copies and open files read-only.
2. Every finding shows its evidence, its confidence, and a "not checked" list.
3. Indicators are not proof. Never write "is malicious", "is safe" or "is vulnerable".
4. "Not found" never means "safe". Say what was not looked at.
5. Damaged or unknown data gives "could not parse". The tool never guesses, crashes or hangs.
6. Every analysis is written to the custody log, with the tool and pack versions.

## Own code only

- Only the Python standard library in the product. No new dependency.
- Other tools may be used in `lab/` as answer keys to compare our results with. Their code is never copied.
- **Nothing under the GPL** goes into the repository, neither code nor data. Data under another free licence needs an entry in `NOTICE` and in
  `docs/THIRD_PARTY.md`.
- No real malware, no real evidence, no passwords or keys of real systems, and no names of private people in test files.
- We do not accept working malware, exploits, or any detector for abuse material.

## Send a change

1. One topic per pull request, with a short text: what, why, how you tested it, and what you did not test.
2. New limits go into `docs/GAPS.md`.
3. **Sign off every commit.** We use the Developer Certificate of Origin (https://developercertificate.org). The line at the end of the commit
   message says that you may give us this work under the project's licence:

   ```
   Signed-off-by: Your Name <your.email@example.com>
   ```

   `git commit -s` writes it for you. Pull requests without this line on every commit are not merged.

Contributions are under the Apache License 2.0, like the rest of the project.
