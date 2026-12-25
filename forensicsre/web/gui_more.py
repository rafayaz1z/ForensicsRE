"""GUI step 6 (branch gui-06): Ask (the rule-based chat helper; run.py ask without --ai and --ai-chat).

The AI options stay off the page, as decided (owner, 2026-12-18): AI answers can have a wrong meaning even when every
check passes. The question goes to run.py ask as a job; run.py never echoes it and logs only its kind."""
from __future__ import annotations

from .gui import Refused
from .gui_pages import field, ok, register


def ask_page(ctx):
    body = ["<p>The answer comes from the rule table and the guides (no AI), cited to finding ids. The custody log "
            "records only the kind of question, the finding ids used and a fingerprint of the answer.</p>",
            ctx.post(ctx.curl("do/ask"),
                     '<p><label>Question: <textarea name="question" rows="3" maxlength="2000" required>'
                     'what should I do next?</textarea></label></p>', "Ask (run.py ask)", cls="block"),
            "<p>Questions that work well: what should I do next? why is F0003 important? what was not checked? "
            "what does entropy mean?</p>",
            "<p>AI answers are not on this page. The optional, EXPERIMENTAL command run.py ask --ai-chat asks a "
            "model on this computer; its answer must be checked against the findings.</p>"]
    return ok(ctx, "Ask", body, current="ask",
              limits="Suggestions are text only: an add-on is never run from an answer. Planned add-ons are named "
                     "but cannot run. The answer is only as good as the findings it cites.")


def ask(ctx, fields):
    q = field(fields, "question").strip()
    if not q:
        raise Refused("Type a question.")
    if len(q) > 2000:
        raise Refused("The question is too long (at most 2000 characters).")
    return ctx.gui.start_job(ctx, "Ask the chat helper", ["ask", "--case", ctx.case.case_id, "--", q], ctx.case.case_id,
                             shown=["ask", "--case", ctx.case.case_id, "<your question>"])


register(pages={"ask": ask_page}, actions={"ask": ask}, built={"ask": "Ask"})
