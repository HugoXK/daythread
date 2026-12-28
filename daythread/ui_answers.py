"""Server-rendered answers to durable human.input questions."""

from __future__ import annotations

import json
import math
from typing import Any, Dict, List

from . import human, ui
from .errors import ValidationError
from .ui import esc


def _structured(schema):
    props = schema.get("properties") or {}
    return bool(props) and not schema.get("additionalProperties") and all(
        key in props for key in schema.get("required", [])
    )


def _choices(rule):
    if "enum" in rule:
        return rule["enum"]
    if rule.get("type") == "boolean":
        return [True, False]
    return None


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError
    return value


def _decode(raw, label):
    try:
        value = json.loads(raw, parse_float=_finite, parse_constant=_finite)
        json.dumps(value, ensure_ascii=False).encode("utf-8")
        return value
    except (ValueError, RecursionError):
        raise ValidationError("Enter valid JSON for {}.".format(label)) from None


def parse(schema: Dict[str, Any], form: Dict[str, list]) -> Dict[str, Any]:
    """Resolve names and types from the stored schema, never hidden fields."""
    if not _structured(schema):
        response = _decode(form.get("response", [""])[0], "the answer")
        if not isinstance(response, dict):
            raise ValidationError("Enter a JSON object.")
        return response
    response = {}
    for index, (key, rule) in enumerate(schema["properties"].items()):
        raw = form.get("field{}".format(index), [""])[0]
        if raw == "":
            if key in schema.get("required", []):
                raise ValidationError("Enter a value for {}.".format(key))
            continue
        choices = _choices(rule)
        if choices is not None:
            if raw not in {str(i) for i in range(len(choices))}:
                raise ValidationError("Choose a value for {}.".format(key))
            response[key] = choices[int(raw)]
        elif rule.get("type") == "string":
            response[key] = raw
        else:
            response[key] = _decode(raw, key)
    return response


def _fields(schema, form):
    if not _structured(schema):
        return (
            '<label class="field">Answer as a JSON object'
            '<textarea name="response" rows="6" required>{}</textarea></label>'
        ).format(esc(form.get("response", ["{}"])[0]))
    fields: List[str] = []
    for index, (key, rule) in enumerate(schema["properties"].items()):
        name = "field{}".format(index)
        value = form.get(name, [""])[0]
        required = key in schema.get("required", [])
        attrs = 'name="{}"{}'.format(name, " required" if required else "")
        choices = _choices(rule)
        kind = rule.get("type")
        hint = ""
        if choices is not None:
            options = ['<option value="">Choose…</option>']
            for i, choice in enumerate(choices):
                label = ("Yes" if choice else "No") if isinstance(choice, bool) else choice
                options.append('<option value="{}"{}>{}</option>'.format(
                    i, " selected" if value == str(i) else "", esc(label)
                ))
            control = '<select {}>{}</select>'.format(attrs, "".join(options))
        elif kind in ("integer", "number"):
            control = '<input type="number" {} step="{}" value="{}">'.format(
                attrs, "1" if kind == "integer" else "any", esc(value)
            )
        else:
            if kind != "string":
                hint = " · JSON " + (kind or "value")
            control = '<textarea {} rows="3">{}</textarea>'.format(attrs, esc(value))
        fields.append('<label class="field">{}{}{} {}</label>'.format(
            esc(key), " (required)" if required else " (optional)", esc(hint), control
        ))
    return "".join(fields)


def page(task, run, csrf, nonce, form=None, error=""):
    expires = human._as_datetime(task["expires_at"])
    body = [
        '<p><a href="/ui/inbox?kind=human_task">← Questions</a></p>',
        '<h1>Run question</h1><section class="card">',
        '<h2>{}</h2>'.format(esc(task["prompt"])),
        '<p><a href="/ui/runs/{}">View run</a> · {} · {}</p>'.format(
            esc(task["run_id"]), esc(run["state"]), esc(task["step_id"])
        ),
        '<p class="muted">Assigned to {} · Expires {}</p>'.format(
            esc(task["assignee"]), esc(task["expires_at"])
        ),
    ]
    if task["status"] != human.PENDING:
        body.append('<p role="status">{}</p>'.format(
            "Answer saved." if task["status"] == human.ANSWERED else "Question expired."
        ))
        next_task = (run.get("waiting_on") or {}).get("human_task")
        if run["state"] == "waiting" and next_task and next_task != task["id"]:
            body.append('<p><a href="/ui/questions/{}">Answer the next question →</a></p>'.format(esc(next_task)))
    elif expires and human._moment() >= expires:
        body.append('<p role="status">Question expired.</p>')
    elif task["assignee"] not in ("user", "any"):
        body.append("<p>Only the assigned operator can answer.</p>")
    elif not waiting(task, run):
        body.append("<p>This run is no longer waiting for this answer.</p>")
    else:
        if error:
            body.append('<p role="alert">{}</p>'.format(esc(error)))
        body.extend([
            '<p>Check the run before answering. Your response is stored and can resume the run. '
            'It grants no new permissions. Keep passwords and tokens out of your answer.</p>',
            '<form class="answer-form" method="post" action="/ui/questions/{}" autocomplete="off">'.format(
                esc(task["id"])
            ),
            ui._csrf_field(csrf),
            _fields(task["schema"], form or {}),
            '<details><summary>Response requirements</summary><pre class="diff">{}</pre></details>'.format(
                esc(json.dumps(task["schema"], ensure_ascii=False, indent=2))
            ),
            '<button type="submit">Save answer and resume</button></form>',
        ])
    body.append("</section>")
    return ui._shell("Inbox", nonce, "".join(body), {}, "")


def waiting(task, run):
    return run["state"] == "waiting" and (run.get("waiting_on") or {}).get("human_task") == task["id"]
