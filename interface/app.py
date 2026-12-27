"""Coquille Streamlit SigmaForge AI (lot A) : 5 onglets + etat partage.

Onglets Scenario et Retrieval : lot A. Brouillon : lot B (interface/tabs/draft.py).
Tests et Export : lot C (interface/tabs/tests.py, interface/tabs/export.py).
Tant qu'un onglet d'un autre lot n'est pas livre, un contenu minimal de repli est
affiche (aucun onglet vide, critere J7) avec la mention explicite du bouchon.

    streamlit run interface/app.py
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st  # noqa: E402

from contract.models import AnnotatedEvent, LogSource, Scenario  # noqa: E402
from rag import deps  # noqa: E402
from rag.config import path  # noqa: E402
from validation.chain import validate  # noqa: E402

st.set_page_config(page_title="SigmaForge AI", layout="wide")

_CSS = """
<style>
:root {
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e; --accent: #a371f7;
    --ok: #3fb950; --danger: #f85149;
}
.stApp { background: var(--bg); color: var(--text); }
.stApp, .stApp button, .stApp input, .stApp select, .stApp label,
.stApp p, .stApp span:not([class*="e1vmumty0"]), .stApp div, .stApp li, .stApp h1, .stApp h2, .stApp h3 {
    font-family: -apple-system, 'Segoe UI', Inter, Roboto, 'Helvetica Neue', Arial, sans-serif !important;
}
.stApp span[class*="e1vmumty0"] { font-family: 'Material Symbols Rounded' !important; }
#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] { visibility: hidden; height: 0; min-height: 0; overflow: hidden; }
a[data-testid="stSkipToContent"] { display: none !important; }
code, pre, textarea, .stTextArea textarea {
    font-family: ui-monospace, 'Cascadia Code', 'JetBrains Mono', Consolas, monospace !important;
    font-size: 13px !important;
}
.sf-header { display: flex; justify-content: space-between; align-items: flex-end;
             padding: 8px 2px 16px; border-bottom: 1px solid var(--border); margin-bottom: 20px; }
.sf-wordmark { font-size: 26px; font-weight: 700; color: var(--text); letter-spacing: -0.3px; }
.sf-wordmark-accent { font-size: 26px; font-weight: 700; color: var(--accent); }
.sf-sub { color: var(--muted); font-size: 13.5px; margin-top: 4px; }
.sf-badges { display: flex; gap: 8px; }
.sf-badge { font-family: ui-monospace, Consolas, monospace; font-size: 10.5px; font-weight: 600;
            letter-spacing: 0.8px; color: var(--muted); border: 1px solid var(--border);
            border-radius: 20px; padding: 3px 10px; text-transform: uppercase; white-space: nowrap; }
div[data-testid="stTabs"] { border-bottom: 1px solid var(--border); }
.stTabs [role="tab"] { background: transparent !important; border: none !important;
    border-bottom: 2px solid transparent !important; border-radius: 0 !important;
    color: var(--muted) !important; font-size: 14.5px !important; font-weight: 500; padding: 8px 14px; }
.stTabs [role="tab"]:hover { color: var(--text) !important; border-bottom-color: var(--border) !important; }
.stTabs [role="tab"][aria-selected="true"] { color: var(--text) !important;
    border-bottom-color: var(--accent) !important; font-weight: 600; }
div[data-testid="stMetric"] { background: var(--surface); border: 1px solid var(--border);
    border-radius: 6px; padding: 12px 14px; }
div[data-testid="stMetric"] label { color: var(--muted); }
.stButton > button { border-radius: 6px; font-weight: 500; }
pre, div[data-testid="stCodeBlock"] { border: 1px solid var(--border); border-radius: 6px; }
div[data-testid="stDataFrame"] { border: 1px solid var(--border); border-radius: 6px; }
hr { border-color: var(--border); }
.stApp a { color: var(--accent); }
section[data-testid="stSidebar"] { background: #10141b; border-right: 1px solid var(--border); }
section[data-testid="stSidebar"] * { color: var(--text); }
.sf-side-title { font-size: 11px; font-weight: 700; letter-spacing: 1.2px; color: var(--muted);
    text-transform: uppercase; margin: 4px 0 12px; }
.sf-step { display: flex; align-items: center; gap: 9px; padding: 5px 0;
    font-size: 13.5px; color: var(--muted); }
.sf-step-done { color: var(--text); }
.sf-dot { width: 8px; height: 8px; min-width: 8px; border-radius: 50%;
    border: 1.5px solid var(--border); background: transparent; display: inline-block; }
.sf-step-done .sf-dot, .sf-dot-ok { background: var(--ok); border-color: var(--ok); }
.sf-status { display: flex; align-items: center; gap: 8px; margin-top: 16px;
    padding: 10px 12px; border: 1px solid var(--border); border-radius: 6px;
    background: var(--surface); font-size: 12.5px; }
.sf-status-ok { color: var(--ok); }
.sf-status-ko { color: var(--danger); }
.sf-meta { color: var(--muted); font-size: 11.5px; margin-top: 10px;
    font-family: ui-monospace, Consolas, monospace; }
@media (max-width: 1100px) {
    .sf-header { flex-wrap: wrap; gap: 10px; }
    .sf-wordmark, .sf-wordmark-accent { font-size: 22px; }
    .sf-badges { flex-wrap: wrap; }
    .sf-sub { font-size: 12px; }
    .stTabs [role="tab"] { padding: 8px 8px !important; font-size: 13px !important; }
    div[data-testid="stMetric"] { padding: 6px 4px !important; }
    div[data-testid="stMetricValue"] { font-size: 18px !important; line-height: 1.2 !important; }
    div[data-testid="stMetricLabel"] { font-size: 9px !important; white-space: normal !important; }
    div[data-testid="stMetricLabel"] p { font-size: 9px !important; }
    .stButton button { min-height: 34px; height: auto !important; padding: 5px 8px !important; }
    .stButton button p { white-space: normal !important; font-size: 11.5px !important; line-height: 1.15 !important; }
}
</style>
"""
st.markdown(_CSS, unsafe_allow_html=True)

STATE_KEYS = {"scenario": None, "retrieved": [], "rule_yaml": "", "validation": None,
              "tests": None, "search_ms": None, "rule_scenario": None,
              "rule_spec": None, "rule_yaml_from_spec": None, "rule_raw": None,
              "rule_yaml_prev": None, "repair_history": [], "prompt_version": None,
              "revision_flash": None}
for key, default in STATE_KEYS.items():
    st.session_state.setdefault(key, default)
S = st.session_state


@st.cache_resource
def get_retriever():
    from rag.retriever import configure
    return configure(path("chroma"))


def scenario_files() -> dict[str, Path]:
    return {p.stem: p for p in sorted(path("scenarios").glob("*.json"))}


def owner_tab(module: str, owner: str, fallback) -> None:
    """Delegue l'onglet a son proprietaire ; repli minimal si le module est absent."""
    try:
        spec = importlib.util.find_spec(module)
    except ModuleNotFoundError:
        spec = None
    if spec is None:
        st.caption(f"Contenu de repli : {module.replace('.', '/')}.py (lot {owner}) n'est pas encore livré.")
        fallback()
        return
    mod = importlib.import_module(module)          # erreurs reelles non masquees
    mod.render(S)


# ---------------------------------------------------------------- onglet Scenario (A)
def tab_scenario() -> None:
    st.subheader("Scénario de menace")
    files = scenario_files()
    mode = st.radio("Source", ["Scénario annoté", "Saisie libre"], horizontal=True)
    if mode == "Scénario annoté" and files:
        ids = list(files)
        default_id = "SC04_etendu" if "SC04_etendu" in ids else ("SC04" if "SC04" in ids else ids[0])
        sid = st.selectbox("Scénario", ids, index=ids.index(default_id))
        try:
            text = files[sid].read_text(encoding="utf-8")
        except OSError as exc:  # ex. fichier bloque par l'antivirus Windows
            st.error(f"{sid} ne peut pas être lu : Windows bloque l'accès au fichier, "
                     f"souvent à cause de l'antivirus ({type(exc).__name__} {exc.errno}).")
            return
        if sid == "SC04_etendu":
            st.caption("Scénario de démonstration séparé du développement et du test d'évaluation.")
        elif sid in {"SC01", "SC02", "SC03", "SC04", "SC05"}:
            st.caption("Scénario d'évaluation : le split strict développement / test est dans data/splits/v3.json.")
        sc = Scenario.model_validate_json(text)
    else:
        c1, c2 = st.columns(2)
        tech = c1.text_input("Technique ATT&CK", "T1059.001")
        desc = c2.text_input("Description", "Execution PowerShell encodee")
        c3, c4, c5 = st.columns(3)
        cat = c3.text_input("category", "process_creation") or None
        prod = c4.text_input("product", "windows") or None
        svc = c5.text_input("service", "") or None
        raw = st.text_area("Événements JSON (liste d'objets {label, event})", "[]", height=120)
        try:
            evs = [AnnotatedEvent(index=i, label=e.get("label", "benign"), source="saisie",
                                  event=e.get("event", e)) for i, e in enumerate(json.loads(raw))]
        except (json.JSONDecodeError, AttributeError, ValueError) as exc:
            st.error(f"JSON invalide : {exc}")
            evs = []
        sc = Scenario(scenario_id="LIBRE", technique=tech, description=desc,
                      logsource=LogSource(category=cat, product=prod, service=svc), events=evs)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Technique", sc.technique)
    m2.metric("Logsource", sc.logsource.category or sc.logsource.service or sc.logsource.product or "-")
    m3.metric("Positifs", sum(e.label == "malicious" for e in sc.events))
    m4.metric("Negatifs", sum(e.label == "benign" for e in sc.events))
    if st.button("Utiliser ce scénario", type="primary"):
        S.scenario = sc
        S.retrieved, S.rule_yaml, S.validation, S.tests = [], "", None, None
        S.rule_scenario = None
        S.rule_spec = S.rule_yaml_from_spec = S.rule_raw = S.rule_yaml_prev = None
        S.repair_history = []
        S.revision_flash = None
        S.prompt_version = None
        st.success(f"Scénario {sc.scenario_id} chargé. Passez à l'onglet Retrieval.")
    with st.expander("Événements"):
        st.dataframe([{"index": e.index, "label": e.label, **e.event} for e in sc.events],
                     width="stretch")


# ---------------------------------------------------------------- onglet Retrieval (A)
def tab_retrieval() -> None:
    st.subheader("F1 · Rechercher une règle similaire")
    if S.scenario is None:
        st.info("Choisissez d'abord un scénario dans l'onglet Scénario.")
        return
    st.write(f"Scénario **{S.scenario.scenario_id}** - {S.scenario.technique} - "
             f"filtre logsource puis similarite vectorielle, fusion avec le jeton exact ATT&CK.")
    k = st.slider("k", 1, 10, 4)
    if st.button("Rechercher", type="primary"):
        r = get_retriever()
        t0 = time.perf_counter()
        S.retrieved = r.search(S.scenario, k)
        S.search_ms = (time.perf_counter() - t0) * 1000
    if S.retrieved:
        st.caption(f"{len(S.retrieved)} règles en {S.search_ms:.0f} ms - index garde-fou actif "
                   f"(5 règles cibles exclues, voir holdout_manifest.json)")
        st.dataframe([{"rang": i + 1, "score": r.similarity, "titre": r.title,
                       "category": r.logsource.category, "product": r.logsource.product,
                       "service": r.logsource.service, "tags": ", ".join(r.attack_tags),
                       "rule_id": r.rule_id} for i, r in enumerate(S.retrieved)],
                     width="stretch", hide_index=True)
        hm = path("holdout_manifest")
        if hm.exists():
            with st.expander("Manifeste de fuite"):
                st.json(json.loads(hm.read_text(encoding="utf-8")))


# ---------------------------------------------------------------- replis B / C
def show_validation(res) -> None:
    cols = st.columns(4)
    for c, (lab, ok) in zip(cols, [("YAML", res.yaml_ok), ("Schema", res.schema_ok),
                                   ("pySigma", res.pysigma_ok), ("Sous-ensemble", res.subset_ok)]):
        c.metric(lab, "OK" if ok else "refus")
    if not res.subset_ok:
        st.error("Règle refusée : " + " | ".join(f"[{i.stage}] {i.code} {i.message}"
                                                 for i in res.issues))


def fallback_draft() -> None:
    if S.scenario is None or not S.retrieved:
        st.info("Lancez d'abord une recherche (onglet Retrieval).")
        return
    if st.button("Produire un brouillon (générateur de repli)", type="primary"):
        S.rule_yaml = deps.get_generator().generate(S.scenario, S.retrieved, [])
        S.rule_yaml_from_spec = S.rule_yaml
        S.rule_spec = None
        S.rule_raw = None
        S.rule_scenario = S.scenario.scenario_id
        S.validation, S.tests = None, None
    S.rule_yaml = st.text_area("YAML Sigma", S.rule_yaml, height=320)
    if S.rule_yaml and st.button("F3 · Valider"):
        S.validation = validate(S.rule_yaml)
    if S.validation is not None:
        show_validation(S.validation)


def fallback_tests() -> None:
    if not S.rule_yaml or S.validation is None:
        st.info("Produisez et validez un brouillon d'abord.")
        return
    if not S.validation.subset_ok:
        st.error("Règle refusée par la validation : aucun score n'est calculé.")
        return
    if st.button("Executer les tests", type="primary"):
        S.tests = deps.score(deps.parse_sigma(S.rule_yaml), S.scenario.events)
    if S.tests:
        t = S.tests
        c = st.columns(7)
        for col, (lab, v) in zip(c, [("TP", t.tp), ("FP", t.fp), ("TN", t.tn), ("FN", t.fn),
                                     ("Precision", t.precision), ("Rappel", t.recall), ("F1", t.f1)]):
            col.metric(lab, "n/a" if v is None else (f"{v:.2f}" if isinstance(v, float) else v))
        if t.false_positives:
            st.dataframe([fp.model_dump() for fp in t.false_positives], width="stretch")


def fallback_export() -> None:
    if not S.rule_yaml:
        st.info("Rien à exporter pour l'instant.")
        return
    st.download_button("Télécharger la règle YAML", S.rule_yaml, file_name="rule.yml")
    st.code(S.rule_yaml, language="yaml")


# ---------------------------------------------------------------- navigation
st.markdown(
    """
    <div class="sf-header">
      <div>
        <span class="sf-wordmark">SigmaForge</span><span class="sf-wordmark-accent"> AI</span>
        <div class="sf-sub">Règles Sigma générées par LLM local sur traces OTRF réelles</div>
      </div>
      <div class="sf-badges">
        <span class="sf-badge">LLM local</span>
        <span class="sf-badge">SigmaHQ · OTRF</span>
        <span class="sf-badge">Sans API cloud</span>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

stubs = deps.using_stubs()
if stubs:
    st.warning("Bouchons actifs (fichiers des lots B/C non livrés) : " + ", ".join(stubs))
t1, t2, t3, t4, t5 = st.tabs(["Scénario", "Retrieval", "Brouillon", "Tests", "Export"])
with t1:
    tab_scenario()
with t2:
    tab_retrieval()
with t3:
    owner_tab("interface.tabs.draft", "B", fallback_draft)
with t4:
    owner_tab("interface.tabs.tests", "C", fallback_tests)
with t5:
    owner_tab("interface.tabs.export", "C", fallback_export)

with st.sidebar:
    _steps = [
        ("Scénario chargé", S.scenario is not None),
        ("Règles récupérées · F1", bool(S.retrieved)),
        ("Brouillon généré · F2", bool(S.rule_yaml)),
        ("Validation OK · F3", bool(getattr(S.validation, "subset_ok", False))),
        ("Tests exécutés · F4", S.tests is not None),
        ("Révision disponible · F5", bool(S.rule_yaml)),
        ("Export prêt · F6", bool(S.rule_yaml) and bool(getattr(S.validation, "subset_ok", False))),
    ]
    _html = ['<div class="sf-side-title">Pipeline</div>']
    for _label, _done in _steps:
        _cls = "sf-step sf-step-done" if _done else "sf-step"
        _html.append(f'<div class="{_cls}"><span class="sf-dot"></span>{_label}</div>')
    try:
        from llm.ollama_client import check_connection

        check_connection()
        _html.append('<div class="sf-status sf-status-ok"><span class="sf-dot sf-dot-ok"></span>'
                     'IA locale connectée · 127.0.0.1:11434</div>')
    except Exception as exc:  # noqa: BLE001 - statut affiché, pas de crash
        _html.append(f'<div class="sf-status sf-status-ko">Moteur IA local injoignable · '
                     f'{type(exc).__name__}</div>')
    from llm import ollama_client

    # processor_label absent si l'application tourne encore avec l'ancien module
    _proc = getattr(ollama_client, "processor_label", lambda: "relancer pour voir le processeur")()
    _html.append(f'<div class="sf-meta">{ollama_client._model()} · {_proc}</div>')
    st.markdown("".join(_html), unsafe_allow_html=True)

