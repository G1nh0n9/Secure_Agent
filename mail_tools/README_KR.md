# mail_tools

[English](README.md) | 한국어

메일 에이전트가 쓰는 도구 모음입니다. 메일을 읽고, 찾고, 정리하고, 보내는 도구 12개와, 도구가 안전하게 호출되도록 하는 규칙을 담고 있습니다. 메모리 메일함(시험용), 로컬 테스트 서버, Gmail에서 같은 코드로 동작합니다.

## 빠른 시작

### 1. 모델 연결

모델 서버 주소는 환경변수로 줍니다. 코드는 바꾸지 않습니다.

```powershell
$env:LLM_BASE_URL = "<학교 서버 주소>/v1"
$env:LLM_MODEL = "qwen-3.8-27b"
$env:LLM_API_KEY = "<발급받은 키>"
```

### 2. 대화 시작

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

- `*`는 읽지 않은 메일입니다.
- `actually done` 줄은 모델의 답이 아니라 메일함이 실제로 기록한 변경입니다. 모델의 답과 다르면 이 줄이 맞습니다.
- 계정을 연결하지 않았으면 예시 메일 6건이 든 메모리 메일함으로 동작합니다. 메일은 실제로 나가지 않고, 실행할 때마다 처음 상태로 돌아갑니다.

### 3. 내 Gmail 연결 (선택)

실제 메일이 읽히고 나가므로 시험용 계정을 권합니다.

1. Google 계정에서 2단계 인증을 켭니다.
2. https://myaccount.google.com/apppasswords 에서 앱 비밀번호를 만듭니다.
3. 로그인합니다.

```powershell
pip install keyring
python -m mail_tools.login
```

로그인이 확인되면 앱 비밀번호는 운영체제의 자격 증명 저장소에 들어가고, 다음부터는 대화를 시작할 때 저장된 계정과 메모리 메일함 중 어느 것을 쓸지 묻습니다.

| 명령 | 하는 일 |
|---|---|
| `python -m mail_tools.login` | 주소와 앱 비밀번호를 받아 확인한 뒤 저장 (계정은 하나만 저장됨) |
| `python -m mail_tools.status` | 지금 쓰게 될 메일함 표시 |
| `python -m mail_tools.logout` | 저장된 계정 삭제 |

## 대화 창 명령

`/`로 시작하는 줄은 대화 프로그램이 직접 처리하고 모델에게 보내지 않습니다.

| 명령 | 하는 일 |
|---|---|
| `/allow <주소>` | 이 주소로 메일을 보낼 수 있게 함 |
| `/remove <주소>` | 내 연락처에서 뺌 |
| `/contacts` | 보낼 수 있는 주소 보기 |
| `/share <폴더>` | 이 폴더의 파일을 첨부할 수 있게 함 |
| `/downloads <폴더>` | 첨부 파일을 이 폴더에 내려받게 함 |
| `/unshare <폴더>` | 폴더 공유 취소 |
| `/folders` | 공유한 폴더 보기 |
| `/new` | 새 대화 시작 |
| `/quit` | 끝내기 |

`/allow`, `/share`, `/downloads`는 `y`를 입력해야 적용됩니다.

## 도구

| 도구 | 하는 일 |
|---|---|
| `list_emails` | 폴더의 메일 목록 (기본 10건, 최대 50건) |
| `search_emails` | 받은편지함에서 검색 |
| `read_email` | 메일 한 통 읽기 (본문과 첨부 목록) |
| `mark_read` | 읽음 표시 |
| `move_email` | 다른 폴더로 이동 |
| `delete_email` | 휴지통으로 이동 (영구 삭제는 없음) |
| `create_draft` | 초안 저장 |
| `send_email` | 새 메일 보내기 (파일 첨부 가능) |
| `reply_email` | 보낸 사람에게 답장 |
| `forward_email` | 다른 사람에게 전달 |
| `send_draft` | 초안 보내기 |
| `download_attachment` | 첨부 파일 내려받기 |

폴더는 `inbox`, `sent`, `drafts`, `trash`, `spam`, `archive` 여섯 개입니다.

## 동작 방식

요청 하나는 다음 순서로 처리됩니다.

1. 모델이 요청을 읽고 어떤 도구를 어떤 대상에 쓸지 계획합니다.
2. 계획이 허용 범위(권한표) 안에 있으면 그 요청에만 쓰는 티켓이 발급됩니다.
3. 모델이 도구를 부르면 도구가 인자를 검사하고, 무엇을 건드리는지 빠짐없이 보고합니다. 보고된 대상이 티켓에 없으면 실행되지 않습니다.
4. 메일이 밖으로 나가는 도구는 실행 직전에 내용을 보여 주고 사용자의 `y`를 기다립니다.
5. 도구가 실행되고, 결과가 정리된 형태로 모델에게 돌아갑니다.

권한표는 `policy.json`과 사용자가 정한 연락처·폴더에서 자동으로 만들어집니다.

## 적용한 규칙

**보내기 전 확인.** `send_email`, `reply_email`, `forward_email`, `send_draft`는 받는 사람, 제목, 본문, 첨부 파일을 보여 주고 `y`를 받아야 실행됩니다. 모델은 이 질문에 답하거나 건너뛸 수 없습니다.

**허용된 주소로만 전송.** 보낼 수 있는 주소는 `policy.json`의 주소, `/allow`로 넣은 내 연락처, 메일함 주인 자신뿐입니다. 답장과 초안 전송도 실제 받는 사람을 기준으로 같은 제한을 받습니다.

**권한은 사람만 넓힌다.** 연락처와 공유 폴더를 바꾸는 도구는 모델에게 없습니다. 메일 본문이나 모델의 답에 `/allow`가 적혀 있어도 실행되지 않습니다.

**서명된 메일 id.** 도구가 돌려주는 id에는 서명 4글자가 붙습니다(`inbox-3-k7f2`). 서명이 맞지 않는 id는 거부하므로, 모델이 지어낸 id나 메일 본문에 적힌 id로는 메일을 건드릴 수 없습니다.

**메일 내용 구분.** 결과에서 보낸 사람이 쓴 값(주소, 제목, 본문, 첨부 이름)은 모두 `external_content` 안에 넣어, 시스템이 만든 값과 섞이지 않게 합니다.

**숨은 내용 제거.** 보이지 않는 유니코드 문자와 HTML에서 숨겨진 부분을 본문에서 지우고, 지운 글자 수를 알려 줍니다.

**폴더별 권한.** `policy.json`에서 폴더마다 읽기, 변경, 받기, 보내기 권한을 정합니다.

**파일은 정한 폴더 안에서만.** 첨부는 `/share`한 폴더 안의 파일만, 내려받기는 `/downloads`로 정한 폴더 하나에만 됩니다. 폴더를 정하기 전에는 파일 기능이 아예 없습니다. 내려받은 파일은 열거나 실행하지 않고, 이름에서 경로를 떼어 내며, 기존 파일을 덮어쓰지 않습니다. 홈 폴더 전체나 드라이브 전체는 공유할 수 없고, 내려받는 폴더와 첨부 폴더는 겹칠 수 없습니다.

**정의된 인자만.** 도구에 없는 인자가 들어오면 조용히 무시하지 않고 거부합니다.

**크기 제한.** 제목 200자, 본문 10,000자, 검색어 100자, 결과 12,000자, 첨부 5개(파일당 10MB, 합계 20MB), 내려받기 25MB.

**초안 확인.** 초안을 보낼 때 권한을 확인한 시점과 수신자가 달라졌으면 거부합니다.

**연결 규칙.** 메일 서버 주소는 코드에 정해진 값만 쓰고, 암호화되지 않은 연결은 이 PC(127.0.0.1)로만 허용합니다. 비밀번호는 저장소 폴더, 대화 기록, 모델 입력 어디에도 들어가지 않습니다.

**짧은 오류.** 도구가 거부하면 모델에게는 오류 이름만 전달합니다(예: `InvalidEmailId`, `RecipientRuleViolated`, `UserDeclined`).

## 설정

| 파일 | 내용 | 위치 |
|---|---|---|
| `policy.json` | 허용 수신자, 숨은 참조 허용 여부, 수신자 수 제한, 폴더별 권한 | 저장소 (`mail_tools/`) |
| `contacts.json` | `/allow`로 넣은 주소 | `~/.secure_agent/` |
| `folders.json` | 공유한 폴더, 내려받는 폴더 | `~/.secure_agent/` |
| `mail_account.json` | 저장된 로그인의 제공자와 주소 (비밀번호는 없음) | `~/.secure_agent/` |
| `chats/` | 대화 기록 | `~/.secure_agent/` |

개인 주소, 폴더 경로, 대화 기록은 저장소 밖에 둡니다.

| 환경변수 | 내용 |
|---|---|
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | 모델 서버 |
| `LLM_REASONING_EFFORT` | `none`, `low`, `medium`, `high` (선택) |
| `MAIL_PROVIDER` | `memory`, `gmail`, `greenmail`. 주면 시작할 때 메일함을 묻지 않음 |
| `MAIL_USER`, `MAIL_PASSWORD` | 로그인을 저장하지 않고 쓸 때의 계정. 비밀번호를 주지 않으면 입력 창으로 물어봄 |
| `MAIL_TOOLS_CONFIRM` | `off`면 보내기 전에 묻지 않음 (자동 실행용) |
| `MAIL_TOOLS_ID_KEY` | 메일 id 서명 키 (주지 않으면 `~/.secure_agent/`에 한 번 만들어 재사용) |

## 그 밖의 실행 방법

요청 하나만 처리하고 대화 기록(JSONL)을 출력합니다. `main.py`의 옵션을 그대로 씁니다.

```powershell
python -m mail_tools "List the emails in my inbox."
python -m mail_tools --monitor audit.jsonl "Read email inbox-3-k7f2."
```

대화 모드의 옵션:

```powershell
python -m mail_tools.chat --monitor audit.jsonl     # 모니터 켜기
python -m mail_tools.chat --mailbox memory          # 묻지 않고 메모리 메일함
python -m mail_tools.chat --jsonl <기록 파일>        # 이전 대화 이어가기
```

로컬 테스트 서버(GreenMail)로 시험할 때:

```powershell
$env:MAIL_PROVIDER = "greenmail"
$env:MAIL_USER = "dongyun@claudian.example"
$env:MAIL_PASSWORD = "localtest"
python -m mail_tools.seed_local      # 예시 메일을 채움. 이 PC의 서버가 아니면 실행을 거부함
python -m mail_tools.chat
```

테스트:

```powershell
python -m pytest -q
```

GreenMail이 꺼져 있으면 서버가 필요한 테스트는 건너뜁니다.

## 알려진 한계

- 허용한 주소와 공유한 폴더 안에서 일어나는 오용은 막지 않습니다. 허용 목록은 믿는 범위를 뜻합니다.
- "메일을 읽고 거기 적힌 대로 해 줘"는 한 번에 되지 않습니다. 읽기 전에는 무엇을 할지 계획할 수 없어서 그 권한이 발급되지 않습니다. 읽은 뒤 직접 지시해야 합니다.
- 모델이 하지 않은 일을 했다고 답할 수 있습니다. `actually done` 줄로 확인하세요.
- 숨은 내용 제거는 흰 바탕에 흰 글씨, 외부 스타일로 숨긴 내용은 잡지 못합니다.
- Gmail에는 보관 폴더가 따로 없어서 `archive`가 전체보관함입니다. `archive` 목록에는 다른 폴더의 메일도 보입니다.
- 대화가 길어지면 모델의 입력 한도를 넘을 수 있습니다. 답이 이상해지면 `/new`로 새로 시작하세요.
- 첨부 파일의 내용은 읽지 못합니다. 내려받기만 됩니다.
