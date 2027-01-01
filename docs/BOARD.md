# A page for the board

`keycensus board` makes one page for people who decide and do not read findings: what you don't know yet, what
NIST's dates affect, who you are waiting on, and what there is to decide.

```bash
keycensus board -i out/inventory.json --vendors vendors.yml -o out/board
```

It writes `board.html`, which prints on one or two pages, and `board.json`. Use the same folder every month:
`board.json` keeps the earlier numbers, and the page shows whether they go down.

![The page: 353 things not known yet, three facts, two decisions and the vendor table](img/board.png)

## "We don't know yet" is a number

The page opens with it, because the other numbers can't be trusted while it is large. It adds up:

- devices a vendor has not answered for (`devices` in `vendors.yml`);
- keys and certificates the scan saw without an algorithm;
- connections whose key exchange could not be tested.

A source the scan could not read in full is named beside the number and not counted, since nobody knows how much
is in it. If the number has not gone down since the last page, that is the first thing to decide.

## The vendor list

`vendors.yml` is a file you write and keep. KeyCensus reads it. It never changes it, and it sends nothing to a
vendor. There is an example in [`examples/vendors.yml`](examples/vendors.yml).

| Field | What it is |
|---|---|
| `name` | The vendor, or the vendor and product |
| `owner` | The one person who chases the answer |
| `devices` | How many you have. Without it the vendor counts as one, and the page says "at least" |
| `asked` | The day you sent the question |
| `answered`, `can_change` | The day they answered, and `yes` or `no`: can the product move to other algorithms? |
| `committed` | The date they gave for it |
| `notice` | The last day to give notice on the contract |
| `replace_months` | How long a replacement would take, from planning to done. 12 if you leave it out |
| `need_by` | When it has to be done. Without it, NIST's date for what the scan found: the end of 2027 for P-256, Ed25519 and similar curves, the end of 2032 for RSA and larger ones |
| `covers` | Patterns (`*` and `?`) for the vendor's items in the scan, by name, source, location or Docker image. They set `need_by` |
| `note` | Anything a reader needs |

### Two dates, and the earlier one counts

Each vendor has two dates: the day the contract notice is due, and the day a replacement would have to start to
be ready by `need_by`. After the first you have lost your leverage, and after the second you have lost the
choice. The earlier one is the deadline.

| Status | When | Next |
|---|---|---|
| Not asked | No `asked` date | The owner sends the question |
| Waiting | Less than 30 days | The owner waits for day 30 |
| No answer yet | 30 days | The owner takes it to the account manager |
| No answer: unknown | 60 days, or the deadline has passed | Start planning a replacement, and stop if they answer |
| Cannot change | They said no | Plan the replacement |
| No date given | They said yes, with no date | Get a date in writing |
| Too late | Their date is after `need_by` | Push for an earlier one and plan a replacement |
| On track | Their date is in time | Check that it is delivered |

Silence never counts as fine. Until a vendor answers, its devices stay in "we don't know yet". Set
`escalate_after_days` and `plan_after_days` at the top of the file to change the 30 and 60 days.

### A question to send

CISA publishes longer questions for vendors. This short one gets the three answers the file needs:

> Which products and firmware versions that we have from you use P-256, Ed25519, RSA or DSA, including to sign
> firmware and updates? Can each one move to ML-KEM and ML-DSA with an update, or does the hardware have to be
> replaced? On what date will that be available to us?

Ask per model and version. Ask about the firmware signature too, because a scan of the network can't see it.

## Ask an assistant

Start the MCP server with the same file, and an assistant can answer "What do I tell the board?" from the same
numbers with its `board_summary` tool ([MCP.md](MCP.md)):

```bash
keycensus mcp -i out/inventory.json --vendors vendors.yml
```

## For a program manager

[Try KeyCensus, step by step](Try-KeyCensus.pdf) goes from the installation to a board page with your own vendors, in
about 30 minutes. `python docs/guide/try_keycensus.py` builds it again after a change.

## What the page does not say

The numbers are for what was scanned and what you listed. A system in neither is missing from the page, and
nothing on it says so. The dates from NIST bind FIPS-validated use and US federal policy. For everyone else they
are a date to plan with.
