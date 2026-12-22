"""Terminal guided wizard (the GUI wizard follows the same steps).

Steps: pick a usage -> show its state and missing dependencies -> ask each
visible option (advanced ones only in advanced mode) with its help text ->
show the plan with diffs -> confirm -> apply -> run the tests.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ..core.errors import YklError
from ..i18n import _
from ..usages.base import OptionSpec, UsageState


class TerminalWizard:
    """Interactive, line-oriented wizard driven by :class:`OptionSpec` lists."""

    def __init__(self, cli, advanced: bool = False) -> None:
        self.cli = cli
        self.app = cli.app
        self.advanced = advanced or self.app.settings.advanced_mode

    def ask_option(self, o: OptionSpec, values: Dict[str, Any]) -> Any:
        """Prompt for one option; empty input keeps the default."""
        cli = self.cli
        cli.p(f"\n{o.label}" + (f" -- {o.help}" if o.help else ""))
        if o.kind == "secret":
            return cli.secret("> ") or None
        if o.kind in ("choice", "multichoice"):
            for i, c in enumerate(o.choices, 1):
                mark = "*" if (c in (o.default or []) if o.kind == "multichoice" else c == o.default) else " "
                cli.p(f"  {mark}{i}. {c}")
            raw = cli.input("> ").strip()
            if not raw:
                return o.default
            picks = [o.choices[int(x) - 1] if x.strip().isdigit() and 0 < int(x) <= len(o.choices) else x.strip()
                     for x in raw.split(",")]
            return picks if o.kind == "multichoice" else picks[0]
        if o.kind == "bool":
            d = "Y/n" if o.default else "y/N"
            raw = cli.input(f"[{d}] > ").strip().lower()
            return o.default if not raw else raw in ("y", "yes", "o", "oui", "j", "ja", "s", "si")
        raw = cli.input(f"[{o.default if o.default not in (None, '') else ''}] > ").strip()
        return raw if raw else o.default

    def pick_usage(self, ctx) -> Optional[str]:
        cli = self.cli
        usages = self.app.usages.all()
        cli.p(_("wizard.pick"))
        for i, u in enumerate(usages, 1):
            st = u.status(ctx).state
            cli.p(f"  {i:2}. {_(u.title_key):45} [{cli.c(_('ustate.' + st.value), st.value)}]")
        raw = cli.input("> ").strip()
        if raw.isdigit() and 0 < int(raw) <= len(usages):
            return usages[int(raw) - 1].id
        return raw or None

    def run(self, usage_id: Optional[str] = None) -> int:
        cli, app = self.cli, self.app
        ctx = app.context()
        usage_id = usage_id or self.pick_usage(ctx)
        if not usage_id:
            return 1
        u = app.usage(usage_id)
        st = u.status(ctx)
        cli.p(f"\n== {_(u.title_key)} ==\n{_(u.description_key)}")
        if st.state is UsageState.MISSING_DEPENDENCY:
            cli.p(cli.c(_("wizard.missing", deps=", ".join(st.missing)), "warn"))
            deps = [s.dependency for s in ctx.deps.missing_among(st.missing)]
            if any(d.packages_for(app.distro.family) for d in deps):
                # Only the tools of this usage, and only after confirmation.
                cli.args.yes = False
                if cli.install_dependencies(deps, app.distro.family) == 0 and not app.dry_run:
                    app.dependencies(refresh=True)
                    ctx = app.context()
                    st = u.status(ctx)
            if st.state is UsageState.MISSING_DEPENDENCY and not cli.confirm(_("wizard.continue_anyway")):
                return 1
        elif st.state is UsageState.NO_DEVICE:
            cli.p(cli.c("; ".join(st.details), "warn"))
        values: Dict[str, Any] = {}
        for o in u.options(ctx):
            values.setdefault(o.name, o.default)
        for o in u.options(ctx):
            if (o.advanced and not self.advanced) or not o.visible(values):
                continue
            values[o.name] = self.ask_option(o, values)
        raw = {k: (",".join(v) if isinstance(v, list) else v) for k, v in values.items() if v is not None}
        try:
            plan = app.plan(usage_id, raw, ctx)
        except YklError as exc:
            cli.p(cli.c(str(exc), "fail"))
            return exc.exit_code
        cli.args.yes = False
        rc = cli._apply(plan)
        if rc == 0 and not app.dry_run:
            for r in app.test(usage_id, raw, ctx):
                state = "n/a" if r.skipped else ("pass" if r.ok else "fail")
                cli.p(f"  [{cli.c(state, state)}] {r.name} {r.detail}")
        return rc
