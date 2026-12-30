# Pointing things at the Community Edition

Every snippet assumes the gateway on `127.0.0.1:8080`.

**The token.** `lyntway up` on loopback needs none. The container image,
and any non-loopback listener, makes one on first start. It is printed
once in the logs as `export LYNTWAY_TOKEN=…` and kept in the data
directory. `lyntway up --print-token` prints it at any time; for the
container image, run `docker run --rm -v lyntway:/data ghcr.io/lynt-x-global/lyntway --print-token`. You can also set `LYNTWAY_TOKEN` yourself. When there is a
token, every provider request carries it in `X-Lyntway-Token`. Your
provider key still goes in `Authorization`, where it always goes, and is
forwarded untouched. The token never is. (The token does not ride as the
API key, because that slot is the provider's.) Below, the header is shown
where it is needed; leave it out when there is no token.

| Client | How the token is sent |
|---|---|
| curl | `-H "X-Lyntway-Token: $LYNTWAY_TOKEN"` |
| OpenAI Python | `OpenAI(default_headers={"X-Lyntway-Token": os.environ["LYNTWAY_TOKEN"]})` |
| OpenAI JS | `new OpenAI({ defaultHeaders: { "X-Lyntway-Token": process.env.LYNTWAY_TOKEN } })` |
| Anthropic Python | `Anthropic(default_headers={"X-Lyntway-Token": os.environ["LYNTWAY_TOKEN"]})` |
| Anthropic JS | `new Anthropic({ defaultHeaders: { "X-Lyntway-Token": process.env.LYNTWAY_TOKEN } })` |
| Claude Code | `export ANTHROPIC_CUSTOM_HEADERS="X-Lyntway-Token: $LYNTWAY_TOKEN"` |
| LiteLLM guardrail | `api_key: os.environ/LYNTWAY_TOKEN` (sent as `x-api-key`) |
| UI, `/api`, `/export`, `/metrics` | `Authorization: Bearer $LYNTWAY_TOKEN` (the UI asks for it once) |

**From another container.** With no token, the gateway answers only to a
loopback name, so a web page cannot reach it under a name of its own. A
LiteLLM container that reaches a `lyntway up` on your host as
`host.docker.internal` is refused for that reason, and the refusal says to
set a token. Start that `lyntway up` with `LYNTWAY_TOKEN` and give LiteLLM
the same value. The container image always has a token, so this does not
come up there.

Routes: `/v1` (OpenAI), `/anthropic`, `/ollama`, `/lm-studio`, `/groq`,
`/mistral`, `/deepseek`, `/openrouter`, `/together`, `/xai`, `/gemini`, and
any `--upstream name=url` you add. `lyntway up --routes` lists them.

## OpenAI SDKs (Python, Node) and anything OpenAI-shaped

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/v1
```

```python
from openai import OpenAI
client = OpenAI()  # reads OPENAI_BASE_URL and OPENAI_API_KEY
r = client.chat.completions.create(model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Write to jordan.sample@example.com"}])
print(r.choices[0].message.content)
```

The reply carries `X-Lyntway-Request-Receipt` and `X-Lyntway-Receipt`
headers. A streamed reply ends with an `event: lyntway` naming its receipt.

## Anthropic SDKs and Claude Code

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080/anthropic
claude          # Claude Code reads ANTHROPIC_BASE_URL
```

## Ollama and LM Studio

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/ollama/v1      # or /lm-studio/v1
```

In the container image these routes point at `host.docker.internal`. Start
the container with `--add-host=host.docker.internal:host-gateway` on Linux.

## LangChain (Python)

```python
from langchain_openai import ChatOpenAI
llm = ChatOpenAI(model="gpt-4o-mini", base_url="http://127.0.0.1:8080/v1")
```

## Vercel AI SDK

```ts
import { createOpenAI } from "@ai-sdk/openai";
const openai = createOpenAI({ baseURL: "http://127.0.0.1:8080/v1" });
```

## Codex CLI

Codex reads `OPENAI_BASE_URL` in the versions we have tried. If yours does
not, define a provider in `~/.codex/config.toml` with
`base_url = "http://127.0.0.1:8080/v1"`.

## Cursor and other editors with their own subscription

A base URL in Cursor's settings applies only to models you added with your
own key. The models Cursor bundles go to Cursor's servers, and no setting
changes that, so this gateway never sees them.

## Inside a LiteLLM proxy you already run

```yaml
guardrails:
  - guardrail_name: lyntway
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://127.0.0.1:8080
      api_key: os.environ/LYNTWAY_TOKEN     # only if the deployment has one
```

Requests are substituted or refused under your `policy.json`, and replies
have substitutes put back. The receipt records what LiteLLM posted. It does
not see LiteLLM's other traffic, and it says nothing about it.

## Portkey and webhook-style gateways

Add a webhook check pointing at `http://127.0.0.1:8080/v1/guardrail`. The
verdict is true unless your policy refuses, and the finding and receipt id
come back in `data`. With Portkey, values your policy substitutes are
replaced in the request through `transformedData` and put back in the
reply; a streamed reply is checked but not put back. A gateway whose
webhook reads only a verdict gets only a verdict.

**If the check errors or times out, Portkey sends the call on unchecked by
default**, and no receipt is written for it, because nothing here read it.
We proved that against Portkey's open-source gateway 1.15.2 on 25 December
2026: a check we answered with an error was recorded in Portkey's hook
results as `"verdict": false` with `"fail_on_error": false`, and the request
reached the model with a card number in it. To have Portkey stop a call
whose check failed, set `deny: true` on the guardrail and `failOnError:
true` on the check:

```json
{
  "before_request_hooks": [{
    "id": "lyntway-in", "type": "guardrail", "deny": true,
    "checks": [{"id": "default.webhook", "parameters": {
      "webhookURL": "http://127.0.0.1:8080/v1/guardrail",
      "headers": {"Authorization": "Bearer <LYNTWAY_TOKEN, if the deployment has one>"},
      "timeout": 10000,
      "failOnError": true
    }}]
  }],
  "after_request_hooks": [{
    "id": "lyntway-out", "type": "guardrail", "deny": true,
    "checks": [{"id": "default.webhook", "parameters": {
      "webhookURL": "http://127.0.0.1:8080/v1/guardrail",
      "headers": {"Authorization": "Bearer <LYNTWAY_TOKEN, if the deployment has one>"},
      "timeout": 10000,
      "failOnError": true
    }}]
  }]
}
```

`deny: true` is what turns our refusal into Portkey's HTTP 446 (proved
live). `failOnError` is Portkey's documented setting for treating an
errored check as a failed one; we have not yet run it against a live
Portkey. The timeout is raised from Portkey's 3 seconds because a check
that answers after Portkey has stopped waiting is a call that went on
unchecked, even though a receipt for it is written here.

## Prometheus

```yaml
scrape_configs:
  - job_name: lyntway
    static_configs: [{targets: ["127.0.0.1:8080"]}]
    # authorization: {credentials: <token>}   # only if the deployment has one
```

## The policy file

`~/.lyntway/ce/policy.json` (`/data/policy.json` in the image) is written on
first start with the default rules spelt out. Save an edit and it applies
within a second. A file that does not parse is refused, and the last good
policy keeps deciding. The terminal and the UI both say so.

```json
{
  "id": "acme",
  "version": "2",
  "default": "allow",
  "rules": [
    {"family": "secret", "min_confidence": "high", "decision": "block"},
    {"class": "pii.email", "upstream": "ollama", "decision": "allow"},
    {"family": "pii", "min_confidence": "high", "decision": "tokenize"}
  ]
}
```

The first matching rule wins. Receipts record the id and the version, plus
a digest of the rules (`2+a1b2c3d4e5f6`), so an edit that forgot to change
the version still changes what the receipts say.
