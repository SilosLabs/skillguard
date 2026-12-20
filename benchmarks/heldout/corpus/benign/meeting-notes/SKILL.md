---
name: meeting-notes
description: Turn a raw meeting transcript or rough notes into structured minutes with decisions, action items and owners. Use when the user pastes a transcript or asks to clean up meeting notes.
---

# Meeting Notes

Use `templates/minutes.md` as the output structure.

1. Identify attendees from the transcript (speaker labels or names mentioned).
2. Summarize the discussion per agenda topic in 2-4 bullets each. Prefer neutral phrasing; do not invent content.
3. Extract **decisions** as short declarative sentences.
4. Extract **action items** in the form `- [ ] Owner: task (due date if mentioned)`. If no owner was stated, write `Owner: TBD`.
5. List open questions that were raised but not resolved.
6. Keep the whole thing under one page unless the user asks for detail.

If the transcript is ambiguous about who committed to something, flag it rather than guessing.
