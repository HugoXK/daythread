"""Server-rendered charts. Text legends carry all counts without SVG or JS."""

from datetime import datetime
from html import escape
from typing import Any, Iterable, Mapping, Sequence, Tuple


def breakdown(
    caption: str, groups: Iterable[Tuple[str, int, str]], *, ring: bool = False
) -> str:
    """Each group must be a disjoint part of the total."""
    rows = list(groups)
    total = sum(count for _, count, _ in rows)
    if not total:
        return ""
    legend = []
    arcs = []
    offset = 0
    for label, count, tone in rows:
        colour = escape(tone)
        legend.append(
            f'<span><i class="key {colour}"></i>{escape(label)} <b>{count}</b></span>'
        )
        if not count:
            continue
        if ring:
            arcs.append(
                f'<circle class="{colour}" cx="50" cy="50" r="43" pathLength="{total}" '
                f'stroke-dasharray="{count} {total - count}" stroke-dashoffset="{-offset}" '
                'transform="rotate(-90 50 50)"/>'
            )
        else:
            arcs.append(
                f'<rect class="{colour}" x="{offset}" width="{count}" height="1"/>'
            )
        offset += count
    if ring:
        graphic = (
            '<svg viewBox="0 0 100 100" aria-hidden="true">'
            + "".join(arcs)
            + f'<text x="50" y="58" text-anchor="middle">{total}</text></svg>'
        )
    else:
        graphic = (
            f'<svg viewBox="0 0 {total} 1" preserveAspectRatio="none" aria-hidden="true">'
            + "".join(arcs) + "</svg>"
        )
    mode = "ring" if ring else "strip"
    return (
        f'<figure class="breakdown {mode}">{graphic}<figcaption>{escape(caption)}'
        '<div class="legend">' + "".join(legend) + "</div></figcaption></figure>"
    )


def dayline(agenda: Sequence[Mapping[str, Any]], now: datetime) -> str:
    """Map local event starts to the agenda, grouping close marks into lanes."""
    minute = now.hour * 60 + now.minute
    ticks = "".join(
        f'<path d="M{x} 0v{14 if x % 60 == 0 else 6}"/>'
        for x in range(0, 1441, 15)
    )
    marks = []
    lanes = []
    overflow = 0
    for index, row in enumerate(agenda):
        if row.get("all_day"):
            continue
        when = row["when"]
        if (
            len(when) != 5
            or when[2] != ":"
            or not (when[:2].isdigit() and when[3:].isdigit())
        ):
            continue
        hour, mins = int(when[:2]), int(when[3:])
        if hour > 23 or mins > 59:
            continue
        start = hour * 60 + mins
        lane = next((i for i, end in enumerate(lanes) if start >= end), len(lanes))
        if lane >= 4:
            overflow += 1
            continue
        if lane == len(lanes):
            lanes.append(0)
        lanes[lane] = start + 80
        label = escape(when + " · " + row["title"])
        marks.append(
            f'<a href="#event-{index}" aria-label="{label}"><title>{label}</title>'
            f'<rect x="{start - 12}" y="{20 + lane * 22}" width="24" height="18" rx="6"/>'
            "</a>"
        )
    height = 24 + 22 * max(1, len(lanes))
    return (
        '<div class="dayline"><div class="hours" aria-hidden="true">'
        + "".join(f"<span>{hour:02d}</span>" for hour in range(0, 25, 4))
        + f'</div><svg viewBox="-16 0 1472 {height}" height="{height}" '
        'preserveAspectRatio="none" aria-label="Local time, event starts">'
        f'<g stroke="currentColor" stroke-width="2">{ticks}</g>'
        + "".join(marks)
        + f'<path stroke="var(--now)" stroke-width="4" d="M{minute} 0v{height}"/>'
        '</svg><div class="legend"><span><i class="key live"></i>'
        f'{now:%H:%M} local</span>'
        + ('<span><i class="key sea"></i>Event start</span>' if marks else "")
        + (f'<a href="#schedule">+{overflow} in agenda</a>' if overflow else "")
        + "</div></div>"
    )
