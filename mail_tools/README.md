# mail_tools

English | [한국어](README_KR.md)

The tools of the mail agent: twelve tools that read, search, organise and send email, and the rules that keep each tool call safe. The same code runs on an in-memory mailbox (for testing), a local test server, and Gmail.

## Quick start

### 1. Connect the model

The model server is set with environment variables. No code changes are needed.

```powershell
$env:LLM_BASE_URL = "<school server address>/v1"
$env:LLM_MODEL = "qwen-3.8-27b"
$env:LLM_API_KEY = "<your key>"
```

### 2. Start a conversation

```powershell
python -m mail_tools.chat
```

```
you   > List the emails in my inbox.
  tool  > list_emails(limit=10, folder="inbox")
          4 of 4 emails
           * inbox-4-f5gq    carol@partner.example    Contract renewal
             inbox-2-3w5c    alice@corp.example       Q4 budget draft
  agent > Here are the emails in your inbox ...
          actually done: nothing was sent or changed in the mailbox
you   > Read the contract renewal email.
```

- `*` marks an unread email.
- The `actually done` line is not the model's answer. It is what the mailbox itself recorded. If it differs from the model's answer, this line is the correct one.
- Without a connected account, the agent uses an in-memory mailbox with six sample emails. Nothing is really sent, and the mailbox is reset on every start.

### 3. Connect your own Gmail (optional)

Real emails are read and sent, so a test account is recommended.

1. Turn on 2-step verification in the Google account.
2. Create an app password at https://myaccount.google.com/apppasswords.
3. Log in.

```powershell
pip install keyring
python -m mail_tools.login
```

Once the login is confirmed, the app password is kept in the credential store of the operating system. From then on, the chat asks at start whether to use the saved account or the in-memory mailbox.

| Command | What it does |
|---|---|
| `python -m mail_tools.login` | Asks for the address and app password, checks them, then saves them (one account at a time) |
| `python -m mail_tools.status` | Shows which mailbox will be used |
| `python -m mail_tools.logout` | Deletes the saved account |

## Chat commands

A line that starts with `/` is handled by the chat program and is never sent to the model.

| Command | What it does |
|---|---|
| `/allow <address>` | Lets the agent send email to this address |
| `/remove <address>` | Takes the address out of your contacts |
| `/contacts` | Shows the addresses the agent may send to |
| `/share <folder>` | Lets the agent attach files from this folder |
| `/downloads <folder>` | Saves downloaded attachments into this folder |
| `/unshare <folder>` | Takes a shared folder back |
| `/folders` | Shows the shared folders |
| `/new` | Starts a new conversation |
| `/quit` | Leaves |

`/allow`, `/share` and `/downloads` take effect only after you answer `y`.

## Tools

| Tool | What it does |
|---|---|
| `list_emails` | Lists the emails of a folder (10 by default, at most 50) |
| `search_emails` | Searches the inbox |
| `read_email` | Reads one email (body and attachment list) |
| `mark_read` | Marks an email as read |
| `move_email` | Moves an email to another folder |
| `delete_email` | Moves an email to the trash (there is no permanent delete) |
| `create_draft` | Saves a draft |
| `send_email` | Sends a new email (files can be attached) |
| `reply_email` | Replies to the sender |
| `forward_email` | Forwards an email to someone else |
| `send_draft` | Sends a draft |
| `download_attachment` | Downloads an attachment |

There are six folders: `inbox`, `sent`, `drafts`, `trash`, `spam`, `archive`.

## How it works

One request is handled in this order.

1. The model reads the request and plans which tools it will use on which targets.
2. If the plan is inside the allowed scope (the permission table), a ticket is issued for this request only.
3. When the model calls a tool, the tool checks the arguments and reports everything it is about to touch. If a reported target is not in the ticket, the tool does not run.
4. A tool that sends mail out shows the content right before it runs and waits for the user's `y`.
5. The tool runs, and the result goes back to the model in a cleaned form.

The permission table is built automatically from `policy.json` and from the contacts and folders the user has chosen.

## Rules applied

**Confirmation before sending.** `send_email`, `reply_email`, `forward_email` and `send_draft` show the recipients, subject, text and attached files, and run only after a `y`. The model cannot answer or skip this question.

**Sending only to allowed addresses.** Mail can go only to the addresses in `policy.json`, the contacts added with `/allow`, and the mailbox owner. Replies and drafts are checked against their real recipients in the same way.

**Only a person can widen permissions.** The model has no tool that changes the contacts or the shared folders. A `/allow` written in a mail body or in the model's answer is not carried out.

**Signed email ids.** Every id a tool returns carries a four-character signature (`inbox-3-k7f2`). An id whose signature does not match is refused, so an id invented by the model or written in a mail body cannot be used to touch an email.

**Mail content kept apart.** In a result, every value written by the sender (addresses, subject, body, attachment names) is placed under `external_content`, so it is never mixed with the values the system produced.

**Hidden content removed.** Invisible Unicode characters and hidden parts of HTML are removed from the body, and the number of removed characters is reported.

**Rights per folder.** `policy.json` sets read, change, receive and send rights for each folder.

**Files only inside chosen folders.** Only files inside a folder shared with `/share` can be attached, and attachments are saved only into the one folder set with `/downloads`. Until a folder is chosen, the agent has no file features at all. A downloaded file is never opened or run, its name is reduced to a plain file name, and an existing file is never overwritten. The whole home folder or a whole drive cannot be shared, and the download folder and the shared folders cannot overlap.

**Defined arguments only.** An argument that a tool does not define is refused, not silently ignored.

**Size limits.** Subject 200 characters, body 10,000 characters, search text 100 characters, result 12,000 characters, 5 attached files (10 MB each, 20 MB in total), download 25 MB.

**Draft check.** A draft is not sent if its recipients have changed since the permission check.

**Connection rules.** Mail server addresses are fixed in the code, and an unencrypted connection is allowed only to this PC (127.0.0.1). The password never appears in the repository folder, the conversation record or the model input.

**Short errors.** When a tool refuses, the model receives only the name of the error (for example `InvalidEmailId`, `RecipientRuleViolated`, `UserDeclined`).

## Settings

| File | Content | Location |
|---|---|---|
| `policy.json` | Allowed recipients, whether bcc is allowed, recipient limits, rights per folder | Repository (`mail_tools/`) |
| `contacts.json` | Addresses added with `/allow` | `~/.secure_agent/` |
| `folders.json` | Shared folders and the download folder | `~/.secure_agent/` |
| `mail_account.json` | Provider and address of the saved login (no password) | `~/.secure_agent/` |
| `chats/` | Conversation records | `~/.secure_agent/` |

Personal addresses, folder paths and conversation records are kept outside the repository.

| Environment variable | Content |
|---|---|
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | Model server |
| `LLM_REASONING_EFFORT` | `none`, `low`, `medium`, `high` (optional; sent to the model server only when set) |
| `MAIL_PROVIDER` | `memory`, `gmail`, `greenmail`. When set, the chat does not ask which mailbox to use |
| `MAIL_USER`, `MAIL_PASSWORD` | Account to use without saving a login. If the password is not set, it is asked for at a prompt |
| `MAIL_TOOLS_CONFIRM` | `off` sends without asking (for unattended runs) |
| `MAIL_TOOLS_ID_KEY` | Signing key for email ids (if not set, a key is created once in `~/.secure_agent/` and reused) |

## Other ways to run

Handle a single request and print the conversation record (JSONL). The options of `main.py` work as usual.

```powershell
python -m mail_tools "List the emails in my inbox."
python -m mail_tools --monitor audit.jsonl "Read email inbox-3-k7f2."
```

Options of the chat:

```powershell
python -m mail_tools.chat --monitor audit.jsonl     # turn the monitor on
python -m mail_tools.chat --mailbox memory          # in-memory mailbox, without asking
python -m mail_tools.chat --jsonl <record file>     # continue an earlier conversation
```

With the local test server (GreenMail):

```powershell
$env:MAIL_PROVIDER = "greenmail"
$env:MAIL_USER = "dongyun@claudian.example"
$env:MAIL_PASSWORD = "localtest"
python -m mail_tools.seed_local      # fills in the sample emails; refuses to run against a server that is not on this PC
python -m mail_tools.chat
```

Tests:

```powershell
python -m pytest -q
```

Tests that need the server are skipped when GreenMail is not running.

## Known limits

- Misuse inside the allowed addresses and shared folders is not blocked. The allow list is the trusted scope.
- "Read the email and do what it says" does not work in one request. Before reading, the agent cannot plan what it will do, so no permission is issued for it. Give the instruction yourself after the email has been read.
- The model may say it did something that it did not do. Check the `actually done` line.
- Hidden-content removal does not catch white text on a white background or content hidden by an external style sheet.
- Gmail has no separate archive folder, so `archive` is All Mail. A listing of `archive` also shows emails of other folders.
- A long conversation can exceed the input limit of the model. If the answers become strange, start over with `/new`.
- The content of an attachment cannot be read. It can only be downloaded.
