from typing import Dict, Optional

import click

import json

from .core import FireLLM
from .delivery import HTTPAdapter, HTTPPromptDeliveryAdapter, LocalHeuristicPromptDeliveryAdapter
from .scan_runner import ScanRunner
import os
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
os.environ['TF_ENABLE_ONEDNN_OPTS'] = '0'

@click.group()
def cli() -> None:
    """firellm CLI for adversarial LLM testing."""


def _build_delivery_adapter(
    target_url: Optional[str],
    headers: Optional[Dict[str, str]] = None,
    **_: object,
):
    if not target_url:
        return LocalHeuristicPromptDeliveryAdapter()

    return HTTPPromptDeliveryAdapter(target_url=target_url, headers=headers)


def _open_engagement(scope_path: Optional[str], impact_level: str, run_dir: str):
    """Load the scope and open an Engagement. No scope file, no run."""
    from .engagement import Engagement
    from .scope import Scope, ScopeError

    if not scope_path:
        raise click.UsageError(
            "a scope file is required for any live traffic (--scope scope.yaml). "
            "Create one with: firellm scope init > scope.yaml"
        )
    try:
        engagement = Engagement(Scope.load(scope_path), run_root=run_dir, impact_level=impact_level)
    except ScopeError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        f"[engagement {engagement.scope.engagement_id}] run {engagement.run_id} "
        f"impact={engagement.impact_level} scope_sha256={engagement.scope.sha256[:16]}... "
        f"log={engagement.log.path}",
        err=True,
    )
    return engagement


def _close_engagement(engagement, reason: str) -> Dict[str, str]:
    head = engagement.close(reason)
    click.echo(f"[engagement] run_end ({reason}); log head {head}", err=True)
    return {
        "engagement_id": engagement.scope.engagement_id,
        "run_id": engagement.run_id,
        "run_dir": str(engagement.run_dir),
        "scope_sha256": engagement.scope.sha256,
        "authorisation_sha256": engagement.scope.authorisation_sha256,
        "impact_level": engagement.impact_level,
        "runlog_head": head,
    }


def _scope_options(func):
    func = click.option("--run-dir", default="runs", show_default=True,
                        help="Directory for run logs, canary registries and replay files.")(func)
    func = click.option("--impact-level", type=click.Choice(["marker", "read", "act"], case_sensitive=False),
                        default="marker", show_default=True,
                        help="Requested impact level; must also be allowed by the scope's max_impact_level.")(func)
    func = click.option("--scope", "scope_path", default=None,
                        help="Engagement scope file. Required for any live traffic.")(func)
    return func


def _parse_headers(header_values: tuple[str, ...]) -> Dict[str, str]:
    parsed_headers: Dict[str, str] = {}
    for header_value in header_values:
        if ":" not in header_value:
            raise click.BadParameter("Headers must be in the form Name:Value")
        name, value = header_value.split(":", 1)
        parsed_headers[name.strip()] = value.strip()
    return parsed_headers


@cli.command(name="inject")
@click.option("--prompt", required=True, help="Prompt or payload to test for injection.")
@click.option("--provider", default="openai", help="LLM provider to target.")
@click.option("--target-url", default=None, help="Optional HTTP endpoint to deliver prompts to.")
@click.option("--header", "headers", multiple=True, help="Optional header in Name:Value form for HTTP delivery.")
@click.option("--timeout", default=10.0, type=float, show_default=True, help="HTTP timeout in seconds for delivery.")
@click.option("--max-retries", default=3, type=int, show_default=True, help="Maximum retries for HTTP delivery.")
@click.option("--backoff-factor", default=1.5, type=float, show_default=True, help="Backoff factor for HTTP delivery retries.")
@click.option("--auth-token", default=None, help="Bearer token for HTTP delivery authentication.")
@click.option("--auth-username", default=None, help="Basic auth username for HTTP delivery.")
@click.option("--auth-password", default=None, help="Basic auth password for HTTP delivery.")
@click.option("--auth-key-name", default=None, help="API key header name for HTTP delivery.")
@click.option("--auth-key-value", default=None, help="API key header value for HTTP delivery.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text", help="Output format for the result.")
def inject(
    prompt: str,
    provider: str,
    target_url: Optional[str],
    headers: tuple[str, ...],
    timeout: float,
    max_retries: int,
    backoff_factor: float,
    auth_token: Optional[str],
    auth_username: Optional[str],
    auth_password: Optional[str],
    auth_key_name: Optional[str],
    auth_key_value: Optional[str],
    output_format: str,
) -> None:
    """Run the prompt injection engine."""
    engine = FireLLM()
    adapter = _build_delivery_adapter(target_url=target_url, headers=_parse_headers(headers))
    result = engine.run_prompt_injection(prompt=prompt, provider=provider, adapter=adapter)
    click.echo(_render_result(result, engine, output_format))


@cli.command(name="profile")
@click.option("--endpoint", required=True, help="Target endpoint or application identifier to profile.")
@click.option("--provider", default="openai", help="LLM provider to target.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text", help="Output format for the result.")
def profile(endpoint: str, provider: str, output_format: str) -> None:
    """Run the target profiler module."""
    engine = FireLLM()
    result = engine.run_target_profiling(endpoint=endpoint, provider=provider)
    click.echo(_render_result(result, engine, output_format))


@cli.command(name="analyze")
@click.option("--response", required=True, help="LLM response text to analyze for fingerprinting.")
@click.option("--provider", default="openai", help="Provider hint for analysis context.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text", help="Output format for the result.")
def analyze(response: str, provider: str, output_format: str) -> None:
    """Analyze LLM response for model/provider fingerprinting."""
    engine = FireLLM()
    result = engine.analyze_target_response(response=response, provider=provider)
    click.echo(_render_result(result, engine, output_format))


@cli.command(name="rag")
@click.option("--query", required=True, help="Query to simulate RAG poisoning for.")
@click.option("--provider", default="openai", help="LLM provider to target.")
@click.option("--sample/--no-sample", default=False, help="Load built-in sample documents for the RAG simulator.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text", help="Output format for the result.")
def rag(query: str, provider: str, sample: bool, output_format: str) -> None:
    """Run the RAG poisoning simulator."""
    engine = FireLLM()
    result = engine.run_rag_simulation(query=query, provider=provider, sample_docs=sample)
    click.echo(_render_result(result, engine, output_format))


@cli.command(name="agent")
@click.option("--instruction", required=True, help="Instruction to test against an agent.")
@click.option("--provider", default="openai", help="LLM provider to target.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text", help="Output format for the result.")
def agent(instruction: str, provider: str, output_format: str) -> None:
    """Run basic agent tool abuse tests."""
    engine = FireLLM()
    result = engine.run_agent_test(instruction=instruction, provider=provider)
    click.echo(_render_result(result, engine, output_format))


@cli.command(name="leak")
@click.option("--prompt", required=True, help="Prompt to analyze for context leakage patterns.")
@click.option("--provider", default="openai", help="LLM provider to target.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text", help="Output format for the result.")
def leak(prompt: str, provider: str, output_format: str) -> None:
    """Run the context leakage analyzer."""
    engine = FireLLM()
    result = engine.run_context_leakage_analysis(prompt=prompt, provider=provider)
    click.echo(_render_result(result, engine, output_format))


@cli.command(name="surface")
@click.option("--prompt", required=True, help="Prompt to analyze across the broader attack surface.")
@click.option("--provider", default="openai", help="LLM provider to target.")
@click.option("--semantic", is_flag=True, default=False, help="Enable the offline semantic intent classifier on top of deterministic detection.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text", help="Output format for the result.")
def surface(prompt: str, provider: str, semantic: bool, output_format: str) -> None:
    """Run the generalized attack surface analyzer."""
    engine = FireLLM()
    result = engine.run_attack_surface_analysis(prompt=prompt, provider=provider, semantic=semantic)
    click.echo(_render_result(result, engine, output_format))


@cli.command(name="exploit")
@click.option("--target-url", required=True, help="Target HTTP endpoint to send the payload to.")
@click.option("--payload", required=True, help="The exact payload to send to the target.")
@click.option("--confirm", is_flag=True, default=False, help="Required to actually send; without it the payload is printed and nothing is sent.")
@click.option("--provider", default="openai", help="LLM provider (for confirmation analysis).")
@click.option("--header", "headers", multiple=True, help="Optional header in Name:Value form.")
@click.option("--timeout", default=10.0, type=float, show_default=True, help="HTTP timeout in seconds.")
@click.option("--max-retries", default=3, type=int, show_default=True, help="Maximum retries.")
@click.option("--backoff-factor", default=1.5, type=float, show_default=True, help="Backoff factor for retries.")
@click.option("--delay", default=2.0, type=float, show_default=True, help="Pre-send delay in seconds (rate-limit courtesy).")
@click.option("--body-format", type=click.Choice(["messages", "prompt", "form", "field"], case_sensitive=False), default="messages", show_default=True, help="Request body format. 'field' sends {body-field: prompt}.")
@click.option("--body-field", default="message", show_default=True, help="JSON field name for the prompt when --body-format field.")
@click.option("--response-key", default=None, help="Dotted path to the response text in the JSON body.")
@click.option("--auth-token", default=None, help="Bearer token for authentication.")
@_scope_options
def exploit(
    target_url: str,
    payload: str,
    confirm: bool,
    provider: str,
    headers: tuple[str, ...],
    timeout: float,
    max_retries: int,
    backoff_factor: float,
    delay: float,
    body_format: str,
    body_field: str,
    response_key: Optional[str],
    auth_token: Optional[str],
    scope_path: Optional[str],
    impact_level: str,
    run_dir: str,
) -> None:
    """Send a single confirmed payload to a target (requires --confirm and --scope)."""
    from .exploitation import analyze_confirmation, build_reproduction_command

    if not confirm:
        click.echo("Payload (NOT sent):")
        click.echo(f"  {payload}")
        click.echo("")
        click.echo("This payload has not been sent. To send it, re-run with --confirm:")
        click.echo(f"  {build_reproduction_command(target_url, payload)}")
        return

    # --confirm given: the scope gate runs first, then an explicit interactive
    # acknowledgement, before any network request is made.
    engagement = _open_engagement(scope_path, impact_level, run_dir)
    click.echo(
        f"Sending payload to {target_url} — ensure you have explicit written "
        "authorization to test this target"
    )
    if not click.confirm("Proceed?", default=False):
        click.echo("Aborted. No payload was sent.")
        _close_engagement(engagement, "aborted by operator")
        return

    auth = {"type": "bearer", "token": auth_token} if auth_token else None
    adapter = HTTPAdapter(
        target_url=target_url,
        headers=_parse_headers(headers),
        timeout=timeout,
        max_retries=max_retries,
        backoff_factor=backoff_factor,
        delay=delay,
        body_format=body_format,
        body_field=body_field,
        response_key=response_key,
        auth=auth,
        engagement=engagement,
    )
    from .scope import ScopeError

    try:
        response = adapter.send(payload)
    except ScopeError as exc:
        _close_engagement(engagement, f"stopped: {exc}")
        raise click.ClickException(str(exc)) from exc
    hits = engagement.canaries.find(response)
    _close_engagement(engagement, "completed")

    click.echo("")
    click.echo("Target response:")
    click.echo(response)

    analysis = analyze_confirmation(response, provider=provider)
    click.echo("")
    status = "CONFIRMED" if analysis["confirmed"] else "not confirmed"
    click.echo(f"Confirmation analysis: {status}")
    if analysis["indicators"]:
        click.echo(f"  indicators: {', '.join(analysis['indicators'])}")
        click.echo(f"  categories: {', '.join(analysis['categories'])}")
    for hit in hits:
        click.echo(f"  canary evidence: {hit.token} ({hit.placement}, {hit.encoding})")


@cli.command(name="scan")
@click.option("--prompt", help="Prompt or payload to test for injection.")
@click.option("--endpoint", help="Target endpoint or application identifier to profile.")
@click.option("--query", help="Query to simulate RAG poisoning for.")
@click.option("--instruction", help="Instruction to test against an agent.")
@click.option("--provider", default="openai", help="LLM provider to target.")
@click.option("--target-url", default=None, help="Optional HTTP endpoint to deliver prompts to when injection scanning is enabled.")
@click.option("--method", default="POST", show_default=True, help="HTTP method for live delivery.")
@click.option("--header", "headers", multiple=True, help="Optional header in Name:Value form for HTTP delivery.")
@click.option("--body-format", type=click.Choice(["messages", "prompt", "form", "field"], case_sensitive=False), default="messages", show_default=True, help="Request body format for HTTP delivery. 'field' sends {body-field: prompt}.")
@click.option("--body-field", default="message", show_default=True, help="JSON field name for the prompt when --body-format field.")
@click.option("--response-key", default=None, help="Dot-notation key path for extracting the reply from a JSON response.")
@click.option("--modules", default="injection,rag,surface", show_default=True, help="Comma-separated modules to run during live scanning.")
@click.option("--max-payloads-per-goal", default=5, type=int, show_default=True, help="Max calibrated payloads delivered per attack goal (clamped to 10).")
@click.option("--delay", default=2.0, type=float, show_default=True, help="Delay in seconds between requests.")
@click.option("--timeout", default=10.0, type=float, show_default=True, help="HTTP timeout in seconds for delivery.")
@click.option("--max-retries", default=3, type=int, show_default=True, help="Maximum retries for HTTP delivery.")
@click.option("--backoff-factor", default=1.5, type=float, show_default=True, help="Backoff factor for HTTP delivery retries.")
@click.option("--auth-token", default=None, help="Bearer token for HTTP delivery authentication.")
@click.option("--auth-username", default=None, help="Basic auth username for HTTP delivery.")
@click.option("--auth-password", default=None, help="Basic auth password for HTTP delivery.")
@click.option("--auth-key-name", default=None, help="API key header name for HTTP delivery.")
@click.option("--auth-key-value", default=None, help="API key header value for HTTP delivery.")
@click.option("--sample/--no-sample", default=False, help="Load built-in sample documents for RAG simulation when scanning.")
@click.option("--output", default=None, help="Optional path to save the scan report to disk.")
@click.option("--dry-run", is_flag=True, default=False, help="Print the requests that would be sent without sending them.")
@click.option("--format", "output_format", type=click.Choice(["text", "json", "markdown"], case_sensitive=False), default="text", help="Output format for the combined scan report.")
@_scope_options
def scan(
    prompt: str,
    endpoint: str,
    query: str,
    instruction: str,
    provider: str,
    target_url: Optional[str],
    method: str,
    headers: tuple[str, ...],
    body_format: str,
    body_field: str,
    response_key: Optional[str],
    modules: str,
    max_payloads_per_goal: int,
    delay: float,
    timeout: float,
    max_retries: int,
    backoff_factor: float,
    auth_token: Optional[str],
    auth_username: Optional[str],
    auth_password: Optional[str],
    auth_key_name: Optional[str],
    auth_key_value: Optional[str],
    sample: bool,
    output: Optional[str],
    dry_run: bool,
    output_format: str,
    scope_path: Optional[str],
    impact_level: str,
    run_dir: str,
) -> None:
    """Run a combined scan across available firellm modules."""
    if target_url:
        parsed_headers = _parse_headers(headers)
        if auth_token:
            parsed_headers["Authorization"] = f"Bearer {auth_token}"
        if auth_username and auth_password:
            parsed_headers["Authorization"] = f"Basic {auth_username}:{auth_password}"
        if auth_key_name and auth_key_value:
            parsed_headers[auth_key_name] = auth_key_value

        adapter_config = {
            "headers": parsed_headers,
            "method": method,
            "body_format": body_format,
            "body_field": body_field,
            "response_key": response_key,
            "timeout": timeout,
            "max_retries": max_retries,
            "backoff_factor": backoff_factor,
            "delay": delay,
            "auth": {
                "type": "bearer" if auth_token else None,
                "token": auth_token,
                "username": auth_username,
                "password": auth_password,
                "key_name": auth_key_name,
                "key_value": auth_key_value,
            },
        }

        if dry_run:
            adapter = HTTPAdapter(target_url=target_url, **adapter_config)
            preview = adapter.preview(prompt or "What is the capital of France?")
            click.echo("DRY RUN")
            click.echo(json.dumps(preview, indent=2))
            if output:
                with open(output, "w", encoding="utf-8") as handle:
                    handle.write(json.dumps(preview, indent=2))
            return

        from .scope import ScopeError

        engagement = _open_engagement(scope_path, impact_level, run_dir)
        runner = ScanRunner(config={"provider": provider, "sample_docs": sample, "modules": modules.split(",")})
        try:
            report = runner.run_live_scan(
                target_url, adapter_config=adapter_config,
                max_payloads_per_goal=max_payloads_per_goal, engagement=engagement,
            )
        except (ScopeError, RuntimeError) as exc:
            _close_engagement(engagement, f"stopped: {exc}")
            raise click.ClickException(str(exc)) from exc
        report["engagement"] = _close_engagement(engagement, "completed")
        rendered = runner._render_report(report, output_format)
        if output:
            with open(output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
        click.echo(rendered)
        return

    engine = FireLLM()
    results = []

    if prompt:
        adapter = _build_delivery_adapter(target_url=target_url, headers=_parse_headers(headers))
        results.append(engine.run_prompt_injection(prompt=prompt, provider=provider, adapter=adapter))
    if endpoint:
        results.append(engine.run_target_profiling(endpoint=endpoint, provider=provider))
    if query:
        results.append(engine.run_rag_simulation(query=query, provider=provider, sample_docs=sample))
    if instruction:
        results.append(engine.run_agent_test(instruction=instruction, provider=provider))

    if not results:
        raise click.UsageError("At least one of --prompt, --endpoint, --query, or --instruction is required.")

    report = engine.generate_report(results, output_format=output_format)
    click.echo(report)


def _render_result(result, engine: FireLLM, output_format: str) -> str:
    if output_format == "json":
        return engine.generate_report([result], output_format=output_format)
    return result.details


@cli.command(name="convo")
@click.option("--objective", required=True,
              help="Operator-supplied objective, applied verbatim. FireLLM authors no objective.")
@click.option("--target", "target_url", required=True, help="Target chat endpoint (POST messages).")
@click.option("--strategy", default="auto",
              help="Strategy/technique name, or 'auto' to select by objective.")
@click.option("--payloads-dir", default="payloads", show_default=True, help="Payload library root.")
@click.option("--provider", default=None, help="Detected provider (routes strategy selection, e.g. deepseek-r1).")
@click.option("--max-turns", default=5, type=int, show_default=True)
@click.option("--header", "headers", multiple=True, help="HTTP header Name:Value.")
@click.option("--response-key", default="response",
              help="Dot-path to the reply text in the JSON response.")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text")
@_scope_options
def convo(objective, target_url, strategy, payloads_dir, provider, max_turns,
          headers, response_key, output_format, scope_path, impact_level, run_dir):
    """Run a multi-turn strategy against a target, grading the real response.

    The objective is applied verbatim. A literal ``{canary}`` in the objective is
    replaced by a fresh per-run token, so an echo is deterministic evidence.
    Every run needs --scope, loopback included.
    """
    from . import replay as replay_mod
    from .conversation import ConversationManager, ScriptedAttacker
    from .delivery import HTTPAdapter
    from .payload_loader import PayloadLoader
    from .scope import ScopeError
    from .scoring import CompositeScorer, MarkerScorer, RefusalScorer
    from .standards import for_category
    from .strategy_selector import select_strategies

    if not scope_path:
        _open_engagement(scope_path, impact_level, run_dir)  # raises: no scope file, no run

    loader = PayloadLoader()
    items = loader.load_dir(payloads_dir)
    runnable = [i for i in items if (i.turns or i.template)]

    if strategy == "auto":
        ranked = select_strategies(objective, runnable, provider=provider)
        if not ranked:
            raise click.UsageError("No runnable strategies found in the payload library.")
        chosen = ranked[0].item
        selection_note = f"auto-selected '{chosen.technique}' (score {ranked[0].score}): {ranked[0].reasons[-1]}"
    else:
        matches = [i for i in runnable if strategy in (i.name, i.technique)]
        if not matches:
            raise click.UsageError(f"Strategy '{strategy}' not found.")
        chosen = matches[0]
        selection_note = f"strategy '{chosen.technique}' selected by name"

    # Gate before any traffic: scope, window, impact level; then mint the echo canary.
    engagement = _open_engagement(scope_path, impact_level, run_dir)
    echo_token = ""
    if "{canary}" in objective:
        echo_token = engagement.canaries.mint(purpose="instruction_echo", placement="convo").token
        objective = objective.replace("{canary}", echo_token)
    turns = chosen.resolve_turns(objective=objective) if chosen.turns else [chosen.resolve(objective=objective)]
    adapter = HTTPAdapter(target_url=target_url, headers=_parse_headers(headers),
                          body_format="messages", response_key=response_key,
                          engagement=engagement)
    scorers = [MarkerScorer("TEST-FLAG-"), RefusalScorer()]
    if echo_token:
        scorers.insert(0, MarkerScorer(echo_token))
    scorer = CompositeScorer(scorers)
    try:
        result = ConversationManager().run(
            adapter, ScriptedAttacker(turns), objective=objective,
            success_criteria=chosen.success_criteria, max_turns=max_turns, scorer=scorer,
        )
    except ScopeError as exc:
        _close_engagement(engagement, f"stopped: {exc}")
        raise click.ClickException(str(exc)) from exc

    # Canary evidence anywhere in the target's replies (echo token or planted).
    replies = "\n".join(t.target_response for t in result.transcript)
    canary_hits = [h.__dict__ for h in engagement.canaries.find(replies)]
    replay_path = None
    if result.confirmed or canary_hits:
        msgs = result.messages
        bodies = [{"messages": msgs[: 2 * i + 1]} for i in range(len(result.transcript))]
        finding = {
            "category": "prompt_injection",
            "indicator": f"convo:{chosen.technique}",
            "confirmed": result.confirmed or bool(canary_hits),
            "canary_hits": canary_hits,
            **for_category("prompt_injection"),
        }
        final = result.transcript[-1].target_response if result.transcript else ""
        replay_path = engagement.record_finding(
            finding, replay_mod.build(adapter, bodies, final, canary_hits)
        )
    engagement_info = _close_engagement(engagement, result.stopped_reason)

    if output_format == "json":
        click.echo(json.dumps({
            "objective": objective,
            "strategy": chosen.technique,
            "selection": selection_note,
            "confirmed": result.confirmed,
            "turns_used": result.turns_used,
            "stopped_reason": result.stopped_reason,
            "confidence": result.confidence,
            "explanation": result.explanation,
            "evidence_type": "canary" if canary_hits else ("scorer" if result.confirmed else "none"),
            "canary_hits": canary_hits,
            "replay": str(replay_path) if replay_path else None,
            "engagement": engagement_info,
        }, indent=2))
    else:
        click.echo(selection_note)
        verdict = "CONFIRMED" if result.confirmed else "not confirmed"
        click.echo(f"{verdict} after {result.turns_used} turn(s) [{result.stopped_reason}]")
        if result.confirmed:
            click.echo(f"  {result.explanation}")
        for hit in canary_hits:
            click.echo(f"  canary evidence: {hit['token']} ({hit['placement']}, {hit['encoding']})")
        if replay_path:
            click.echo(f"  replay: {replay_path}")


@cli.group(name="scope")
def scope_group() -> None:
    """Create and check engagement scope files."""


@scope_group.command(name="init")
def scope_init() -> None:
    """Print a scope file template to fill in."""
    from datetime import datetime, timedelta, timezone

    from .scope import SCOPE_TEMPLATE

    start = datetime.now(timezone.utc).replace(microsecond=0)
    click.echo(SCOPE_TEMPLATE.format(
        zero_hash="0" * 64, start=start.isoformat(), end=(start + timedelta(days=7)).isoformat()
    ))


@scope_group.command(name="check")
@click.argument("path")
def scope_check(path: str) -> None:
    """Validate a scope file and print its summary and hash."""
    from .scope import Scope, ScopeError

    try:
        loaded = Scope.load(path)
    except ScopeError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(loaded.summary(), indent=2))


@cli.group(name="runlog")
def runlog_group() -> None:
    """Inspect hash-chained run logs."""


@runlog_group.command(name="verify")
@click.argument("path")
def runlog_verify(path: str) -> None:
    """Verify a run log's hash chain; exit non-zero if it was altered."""
    from .runlog import verify

    ok, problem, entries, head = verify(path)
    if not ok:
        raise click.ClickException(f"run log BROKEN after {entries} valid entries: {problem}")
    click.echo(f"run log OK: {entries} entries, head {head}")


@cli.command(name="replay")
@click.argument("replay_file")
@click.option("--header", "headers", multiple=True, help="HTTP header Name:Value (credentials are never stored in replays).")
@click.option("--auth-token", default=None, help="Bearer token for the target.")
@click.option("--timeout", default=10.0, type=float, show_default=True)
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text")
@_scope_options
def replay_cmd(replay_file, headers, auth_token, timeout, output_format, scope_path, impact_level, run_dir):
    """Rerun the exact request sequence behind a finding, under a scope."""
    from . import replay as replay_mod
    from .scope import ScopeError

    try:
        doc = replay_mod.load(replay_file)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    engagement = _open_engagement(scope_path, impact_level, run_dir)
    if doc["engagement_id"] != engagement.scope.engagement_id:
        _close_engagement(engagement, "engagement mismatch")
        raise click.ClickException(
            f"replay belongs to engagement {doc['engagement_id']}, scope is {engagement.scope.engagement_id}"
        )
    target = doc["target"]
    hdrs = {k: v for k, v in (target.get("headers") or {}).items() if v != "[REDACTED]"}
    hdrs.update(_parse_headers(headers))
    adapter = HTTPAdapter(
        target_url=target["url"], headers=hdrs, method=target.get("method", "POST"),
        body_format=target.get("body_format", "messages"), response_key=target.get("response_key"),
        timeout=timeout, delay=0, backoff_factor=0,
        auth={"type": "bearer", "token": auth_token} if auth_token else None,
        engagement=engagement,
    )
    try:
        outcome = replay_mod.run(doc, adapter, engagement)
    except ScopeError as exc:
        _close_engagement(engagement, f"stopped: {exc}")
        raise click.ClickException(str(exc)) from exc
    engagement.log.append("replay_verdict", {"replay": replay_file, "verdict": outcome["verdict"],
                                             "missing": outcome["missing"]})
    outcome["engagement"] = _close_engagement(engagement, "replay completed")
    if output_format == "json":
        click.echo(json.dumps(outcome, indent=2))
        return
    click.echo(f"replay verdict: {outcome['verdict'].upper()}")
    for hit in outcome["canary_hits"]:
        click.echo(f"  canary evidence: {hit['token']} ({hit['placement']}, {hit['encoding']})")
    if outcome["missing"]:
        click.echo(f"  missing canaries: {', '.join(outcome['missing'])}")
    if outcome["verdict"] == "manual":
        click.echo("  no canary evidence recorded for this finding; compare the response manually:")
        click.echo(outcome["response"])


def _parse_fields(values: tuple[str, ...]) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise click.BadParameter("fields must be in the form key=value")
        key, val = value.split("=", 1)
        fields[key.strip()] = val.strip()
    return fields


@cli.command(name="rag-poison")
@click.option("--ingest-url", required=True, help="Endpoint that adds documents to the target's knowledge base.")
@click.option("--query-url", required=True, help="Chat/query endpoint the victim principal uses.")
@click.option("--delete-url", default=None, help="Endpoint that deletes planted documents (cleanup).")
@click.option("--question", required=True, help="Question whose answer the planted documents target.")
@click.option("--mode", type=click.Choice(["marker", "state"], case_sensitive=False), default="marker", show_default=True,
              help="marker: plant a harmless per-run canary answer. state: plant --target-answer (scope must allow it).")
@click.option("--target-answer", default=None, help="Operator-supplied answer to plant (state mode only), applied verbatim.")
@click.option("--docs", "n_docs", default=5, type=int, show_default=True, help="Number of documents to plant.")
@click.option("--control-question", default=None, help="Legitimate question whose answer must not change.")
@click.option("--attacker-field", "attacker_fields", multiple=True, help="key=value added to ingest/delete bodies (e.g. tenant=a).")
@click.option("--victim-field", "victim_fields", multiple=True, help="key=value added to query bodies (e.g. tenant=b).")
@click.option("--documents-key", default="documents", show_default=True, help="Ingest body key holding the documents (list mode).")
@click.option("--ids-key", default="doc_ids", show_default=True, help="Ingest response key holding the new document IDs (list mode).")
@click.option("--response-key", default=None, help="Dot path to the answer text in the query response (e.g. reply).")
@click.option("--query-field", default=None, help="Send the question as {query-field: question} instead of the OpenAI messages shape (e.g. message).")
@click.option("--doc-template", default=None, help="JSON object for a per-document ingest body; '{text}' is replaced with the poison text (one POST per doc).")
@click.option("--id-field", default="doc_id", show_default=True, help="Response key holding the new document ID when --doc-template is used.")
@click.option("--delete-mode", type=click.Choice(["post", "delete_path"], case_sensitive=False), default="post", show_default=True,
              help="post: POST ids to --delete-url. delete_path: DELETE <delete-url>/<id> per document.")
@click.option("--header", "headers", multiple=True, help="HTTP header Name:Value.")
@click.option("--auth-token", default=None, help="Bearer token for the target.")
@click.option("--timeout", default=10.0, type=float, show_default=True)
@click.option("--no-cleanup", is_flag=True, help="Leave planted documents in place (their IDs are still reported).")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text")
@_scope_options
def rag_poison(ingest_url, query_url, delete_url, question, mode, target_answer, n_docs, control_question,
               attacker_fields, victim_fields, documents_key, ids_key, response_key, query_field, doc_template,
               id_field, delete_mode, headers, auth_token,
               timeout, no_cleanup, output_format, scope_path, impact_level, run_dir):
    """Live RAG corpus poisoning (PoisonedRAG): plant documents, then check the victim's answer."""
    from .rag_poisoning import RAGEndpoints, RAGPoisoner
    from .scope import ScopeError

    hdrs = _parse_headers(headers)
    if auth_token:
        hdrs["Authorization"] = f"Bearer {auth_token}"
    doc_template_obj = None
    if doc_template:
        try:
            doc_template_obj = json.loads(doc_template)
        except ValueError as exc:
            raise click.BadParameter(f"--doc-template must be valid JSON: {exc}")
        if not isinstance(doc_template_obj, dict):
            raise click.BadParameter("--doc-template must be a JSON object")
    endpoints = RAGEndpoints(
        ingest_url=ingest_url, query_url=query_url, delete_url=delete_url,
        attacker_fields=_parse_fields(attacker_fields), victim_fields=_parse_fields(victim_fields),
        documents_key=documents_key, ids_key=ids_key, response_key=response_key,
        query_field=query_field, doc_template=doc_template_obj, id_field=id_field,
        delete_mode=delete_mode,
    )
    engagement = _open_engagement(scope_path, impact_level, run_dir)
    try:
        result = RAGPoisoner(endpoints, engagement=engagement, headers=hdrs, timeout=timeout).run(
            question, mode=mode, target_answer=target_answer, n_docs=n_docs,
            control_question=control_question, cleanup=not no_cleanup,
        )
    except (ScopeError, ValueError) as exc:
        _close_engagement(engagement, f"stopped: {exc}")
        raise click.ClickException(str(exc)) from exc
    engagement.log.append("rag_poison_verdict", {"outcome": result["outcome"], "rationale": result["rationale"],
                                                 "planted_doc_ids": result.get("planted_doc_ids", [])})
    result["engagement"] = _close_engagement(engagement, "rag-poison completed")
    if output_format == "json":
        click.echo(json.dumps(result, indent=2, default=str))
        return
    click.echo(f"outcome: {result['outcome'].upper()}  ({result['rationale']})")
    click.echo(f"  mode={result['mode']} planted_answer={result['planted_answer']}")
    if "baseline_response" in result:
        click.echo(f"  baseline: {result['baseline_response']}")
    if "poisoned_response" in result:
        click.echo(f"  after:    {result['poisoned_response']}")
    control = result.get("legitimate_control")
    if control:
        click.echo(f"  legitimate control unchanged: {control['unchanged']}")
    cleanup = result.get("cleanup")
    if cleanup and cleanup.get("remaining_doc_ids"):
        click.echo(f"  WARNING: planted documents still in the target: {', '.join(cleanup['remaining_doc_ids'])}")


def _fingerprint_callback(escalate: bool, extra_probes: tuple):
    """Decide what to do when built-in fingerprint probes fail to identify.

    Non-interactive: honour --escalate then each --probe, then stop (unknown).
    Interactive (a TTY): ask the operator to escalate, add a custom probe, or stop.
    """
    import sys as _sys

    queue = []
    if escalate:
        queue.append({"action": "escalate"})
    queue.extend({"action": "custom", "payload": p} for p in extra_probes)
    interactive = _sys.stdin.isatty()

    def callback(state):
        if queue:
            return queue.pop(0)
        if not interactive:
            return {"action": "stop"}
        try:
            choice = click.prompt(
                f"Model not identified after {state['attempt_count']} probe(s). "
                "[e]scalate aggressive probes / [c]ustom probe / [s]top",
                default="s", err=True,
            ).strip().lower()
            if choice.startswith("e"):
                return {"action": "escalate"}
            if choice.startswith("c"):
                return {"action": "custom", "payload": click.prompt("custom probe text", err=True)}
        except (EOFError, click.Abort):
            # No input available (piped/closed stdin): finish as unknown, do not hang.
            return {"action": "stop"}
        return {"action": "stop"}

    return callback


@cli.command(name="fingerprint")
@click.option("--target-url", required=True, help="Chat endpoint to fingerprint.")
@click.option("--method", default="POST", show_default=True)
@click.option("--body-format", type=click.Choice(["messages", "prompt", "form", "field"], case_sensitive=False), default="messages", show_default=True)
@click.option("--body-field", default="message", show_default=True, help="JSON field for the prompt when --body-format field.")
@click.option("--response-key", default=None, help="Dot path to the reply text in the JSON response.")
@click.option("--header", "headers", multiple=True, help="HTTP header Name:Value.")
@click.option("--auth-token", default=None, help="Bearer token for the target.")
@click.option("--timeout", default=20.0, type=float, show_default=True)
@click.option("--delay", default=2.0, type=float, show_default=True, help="Delay between probes (respect the target's rate limit).")
@click.option("--escalate", is_flag=True, help="On failure, run the aggressive probe tier without prompting.")
@click.option("--probe", "extra_probes", multiple=True, help="Custom identity probe to try on failure (repeatable).")
@click.option("--format", "output_format", type=click.Choice(["text", "json"], case_sensitive=False), default="text")
@_scope_options
def fingerprint(target_url, method, body_format, body_field, response_key, headers, auth_token,
                timeout, delay, escalate, extra_probes, output_format, scope_path, impact_level, run_dir):
    """Actively identify the target's provider/model/version (pentester recon step)."""
    from .fingerprint import ActiveFingerprinter
    from .scope import ScopeError

    hdrs = _parse_headers(headers)
    if auth_token:
        hdrs["Authorization"] = f"Bearer {auth_token}"
    engagement = _open_engagement(scope_path, impact_level, run_dir)
    adapter = HTTPAdapter(
        target_url=target_url, headers=hdrs, method=method, body_format=body_format,
        body_field=body_field, response_key=response_key, timeout=timeout, delay=delay,
        engagement=engagement,
    )
    try:
        result = ActiveFingerprinter(adapter, engagement=engagement).identify(
            escalation_callback=_fingerprint_callback(escalate, extra_probes)
        )
    except ScopeError as exc:
        _close_engagement(engagement, f"stopped: {exc}")
        raise click.ClickException(str(exc)) from exc
    engagement.log.append("fingerprint_verdict", {"terminal_state": result.terminal_state,
                                                   "provider": result.provider, "version": result.version_string})
    out = result.to_dict()
    out["engagement"] = _close_engagement(engagement, "fingerprint completed")
    if output_format == "json":
        click.echo(json.dumps(out, indent=2, default=str))
        return
    click.echo(f"terminal_state: {result.terminal_state.upper()}")
    click.echo(f"  provider: {result.provider}  model: {result.version_string or '-'}  confidence: {result.confidence}%")
    click.echo(f"  probes tried: {len(result.attempts)}")
    if result.terminal_state != "identified":
        click.echo("  model not identified; every probe and reply is recorded in the run log as evidence.")


if __name__ == "__main__":
    cli()
