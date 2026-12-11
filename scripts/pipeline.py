"""Pipeline threat-informed GRC.

perfil de ameaça (ATT&CK) -> controles NIST 800-53 (CTID) -> controles ISO 27001:2022
-> maturidade da empresa fictícia -> exposição residual -> prioridades.

Uso:  python scripts/baixar_dados.py && python scripts/pipeline.py
Saídas em output/.
"""
from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

RAIZ = Path(__file__).resolve().parent.parent
DATA, CONFIG, OUT = RAIZ / "data", RAIZ / "config", RAIZ / "output"
STIX = DATA / "enterprise-attack-20.1.json"
CTID = DATA / "nist_800_53-rev5_attack-16.1-enterprise.json"
MATURIDADE_MAX = 3


# ---------------------------------------------------------------- ATT&CK ----
def ativo(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def attack_id(o: dict) -> str | None:
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None


def carregar_attack():
    objs = json.loads(STIX.read_text(encoding="utf-8"))["objects"]
    por_stix = {o["id"]: o for o in objs}
    por_id = {attack_id(o): o for o in objs if ativo(o) and attack_id(o)}

    usos = defaultdict(set)          # stix_id do ator -> stix_ids de técnicas
    mitigacoes = defaultdict(set)    # T#### -> M####
    sucessores = defaultdict(set)    # T#### novo -> T#### antigos (revoked-by)
    for r in objs:
        if r["type"] != "relationship":
            continue
        tipo = r.get("relationship_type")
        if tipo == "revoked-by":
            novo, antigo = attack_id(por_stix[r["target_ref"]]), attack_id(por_stix[r["source_ref"]])
            sucessores[novo].add(antigo)
        if not ativo(r):
            continue
        if tipo == "uses" and r["target_ref"].startswith("attack-pattern"):
            usos[r["source_ref"]].add(r["target_ref"])
        elif tipo == "mitigates" and r["source_ref"].startswith("course-of-action"):
            alvo = por_stix.get(r["target_ref"])
            if alvo and ativo(alvo):
                mitigacoes[attack_id(alvo)].add(attack_id(por_stix[r["source_ref"]]))

    matriz = next(o for o in objs if o["type"] == "x-mitre-matrix")
    taticas = [por_stix[t] for t in matriz["tactic_refs"]]
    ordem_taticas = [(t["x_mitre_shortname"], t["name"]) for t in taticas]
    return por_stix, por_id, usos, mitigacoes, sucessores, ordem_taticas


# ------------------------------------------------------------- mapeamentos ---
def carregar_ctid() -> dict[str, set[str]]:
    mapa = defaultdict(set)
    for m in json.loads(CTID.read_text(encoding="utf-8"))["mapping_objects"]:
        if m["status"] == "complete" and m["capability_id"]:
            mapa[m["attack_object_id"]].add(m["capability_id"])
    return mapa


def carregar_crosswalk() -> dict[str, list[str]]:
    with open(CONFIG / "crosswalk_nist_iso27001.csv", encoding="utf-8") as f:
        return {l["nist_800_53"]: l["iso_27001_2022"].split(";") for l in csv.DictReader(f)}


def carregar_maturidade() -> dict[str, dict]:
    with open(CONFIG / "maturidade_empresa.csv", encoding="utf-8") as f:
        return {l["iso"]: {**l, "maturidade": int(l["maturidade"])} for l in csv.DictReader(f)}


def resolver_nist(tid: str, ctid, sucessores) -> tuple[set[str], str]:
    """Devolve (controles NIST, como foram obtidos)."""
    if tid in ctid:
        return ctid[tid], "direto (CTID)"
    antigos = {c for a in sucessores.get(tid, ()) for c in ctid.get(a, ())}
    if antigos:
        return antigos, "via ID antigo (" + ", ".join(sorted(sucessores[tid])) + ")"
    pai = tid.split(".")[0]
    if pai != tid and pai in ctid:
        return ctid[pai], f"via técnica-mãe ({pai})"
    return {"DETECCAO"}, "sem mitigação preventiva: só detecção (suposição do autor)"


# ------------------------------------------------------------------ main ----
def main() -> None:
    OUT.mkdir(exist_ok=True)
    perfil = json.loads((CONFIG / "perfil_ameaca.json").read_text(encoding="utf-8"))
    por_stix, por_id, usos, mitigacoes, sucessores, ordem_taticas = carregar_attack()
    ctid, crosswalk, maturidade = carregar_ctid(), carregar_crosswalk(), carregar_maturidade()

    # 1) perfil de ameaça: técnica -> atores
    atores_por_tecnica: dict[str, set[str]] = defaultdict(set)
    for ator, cfg in perfil["atores"].items():
        for i in cfg["ids"]:
            for t_stix in usos[por_id[i]["id"]]:
                t = por_stix[t_stix]
                if ativo(t):
                    atores_por_tecnica[attack_id(t)].add(ator)

    # 2) técnica -> NIST -> ISO -> cobertura -> exposição
    linhas, sem_iso = [], set()
    prioridade_iso: dict[str, float] = defaultdict(float)
    tecnicas_iso: dict[str, set[str]] = defaultdict(set)
    for tid, atores in atores_por_tecnica.items():
        t = por_id[tid]
        nist, origem = resolver_nist(tid, ctid, sucessores)
        iso = sorted({i for c in nist for i in crosswalk.get(c, [])}, key=lambda x: [int(p) for p in x.split(".")])
        sem_iso |= {c for c in nist if c not in crosswalk}
        notas = [maturidade[i]["maturidade"] for i in iso if i in maturidade]
        cobertura = (sum(notas) / len(notas) / MATURIDADE_MAX) if notas else 0.0
        peso = len(atores)
        exposicao = round(peso * (1 - cobertura), 2)
        for i in iso:
            if i in maturidade:
                lacuna = 1 - maturidade[i]["maturidade"] / MATURIDADE_MAX
                prioridade_iso[i] += peso * lacuna
                tecnicas_iso[i].add(tid)
        linhas.append({
            "tecnica": tid,
            "nome": t["name"],
            "taticas": ";".join(p["phase_name"] for p in t.get("kill_chain_phases", [])),
            "atores": ";".join(sorted(atores)),
            "qtd_atores": peso,
            "mitigacoes_attack": ";".join(sorted(mitigacoes.get(tid, []))) or "-",
            "nist_800_53": ";".join(sorted(nist)),
            "origem_mapeamento": origem,
            "iso_27001": ";".join(iso),
            "cobertura_pct": round(cobertura * 100),
            "exposicao": exposicao,
        })
    linhas.sort(key=lambda l: (-l["exposicao"], -l["qtd_atores"], l["tecnica"]))

    with open(OUT / "tecnicas.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)

    controles = sorted(
        (
            {
                "iso": i,
                "controle": maturidade[i]["controle"],
                "maturidade": maturidade[i]["maturidade"],
                "esforco": maturidade[i]["esforco"],
                "tecnicas_cobertas": len(tecnicas_iso[i]),
                "prioridade": round(p, 1),
                "evidencia": maturidade[i]["evidencia_ficticia"],
            }
            for i, p in prioridade_iso.items()
        ),
        key=lambda c: (-c["prioridade"], [int(p) for p in c["iso"].split(".")]),
    )
    with open(OUT / "controles_prioridade.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(controles[0]))
        w.writeheader()
        w.writerows(controles)

    # 3) camadas do ATT&CK Navigator
    def camada(nome, descricao, campo, maximo, cores):
        return {
            "name": nome,
            "versions": {"attack": "20", "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": descricao,
            "gradient": {"colors": cores, "minValue": 0, "maxValue": maximo},
            "hideDisabled": False,
            "techniques": [
                {
                    "techniqueID": l["tecnica"],
                    "score": l[campo],
                    "comment": f"Atores: {l['atores']} | ISO: {l['iso_27001']} | cobertura {l['cobertura_pct']}%",
                    "enabled": True,
                }
                for l in linhas
            ],
            "legendItems": [],
            "showTacticRowBackground": True,
            "selectSubtechniquesWithParent": False,
        }

    qtd_atores = len(perfil["atores"])
    (OUT / "camada_perfil_ameaca.json").write_text(json.dumps(camada(
        "Perfil de ameaça: ransomware x indústria",
        "Score = quantos dos 4 atores (Qilin, Akira, Play, INC Ransom) usam a técnica. ATT&CK v20.1.",
        "qtd_atores", qtd_atores, ["#fff5eb", "#fd8d3c", "#a63603"]), ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT / "camada_exposicao_residual.json").write_text(json.dumps(camada(
        "Exposição residual: NordMetal (fictícia)",
        "Score = qtd. de atores x (1 - cobertura dos controles ISO 27001 mapeados).",
        "exposicao", qtd_atores, ["#f7fcf5", "#fec44f", "#cb181d"]), ensure_ascii=False, indent=2), encoding="utf-8")

    # 4) heatmaps em PNG
    gerar_heatmap(linhas, ordem_taticas, "qtd_atores", qtd_atores,
                  "Perfil de ameaça: técnicas usadas por Qilin, Akira, Play e INC Ransom",
                  "nº de atores", OUT / "heatmap_perfil_ameaca.png", ["#fff5eb", "#fd8d3c", "#a63603"])
    gerar_heatmap(linhas, ordem_taticas, "exposicao", qtd_atores,
                  "Exposição residual da NordMetal (fictícia)",
                  "exposição", OUT / "heatmap_exposicao_residual.png", ["#f7fcf5", "#fec44f", "#cb181d"])

    # 5) resumo para o relatório
    resumo = {
        "tecnicas": len(linhas),
        "por_origem": {},
        "controles_nist": len({c for l in linhas for c in l["nist_800_53"].split(";")} - {"DETECCAO"}),
        "controles_iso": len(controles),
        "nist_sem_ponte_iso": sorted(sem_iso - {"DETECCAO"}),
        "cobertura_media_pct": round(sum(l["cobertura_pct"] for l in linhas) / len(linhas)),
        "tecnicas_4_atores": [f'{l["tecnica"]} {l["nome"]}' for l in linhas if l["qtd_atores"] == qtd_atores],
    }
    for l in linhas:
        chave = l["origem_mapeamento"].split(" (")[0]
        resumo["por_origem"][chave] = resumo["por_origem"].get(chave, 0) + 1
    (OUT / "resumo.json").write_text(json.dumps(resumo, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(resumo, ensure_ascii=False, indent=2))


def gerar_heatmap(linhas, ordem_taticas, campo, maximo, titulo, rotulo, destino, cores):
    cmap = LinearSegmentedColormap.from_list("c", cores)
    colunas = []
    for curto, nome in ordem_taticas:
        itens = sorted((l for l in linhas if curto in l["taticas"].split(";")), key=lambda l: -l[campo])
        if itens:
            colunas.append((nome, itens))
    altura = max(len(i) for _, i in colunas)
    fig, ax = plt.subplots(figsize=(2.15 * len(colunas), 0.36 * altura + 1.6))
    for x, (nome, itens) in enumerate(colunas):
        ax.text(x + 0.5, -0.6, nome, ha="center", va="bottom", fontsize=8.5, weight="bold", wrap=True)
        for y, l in enumerate(itens):
            v = l[campo]
            ax.add_patch(plt.Rectangle((x + 0.03, y + 0.05), 0.94, 0.9, color=cmap(v / maximo), ec="#999", lw=0.4))
            nome_t = l["nome"] if len(l["nome"]) <= 22 else l["nome"][:21] + "…"
            cor = "white" if v / maximo > 0.6 else "black"
            ax.text(x + 0.06, y + 0.5, f'{l["tecnica"]}  {nome_t}', va="center", fontsize=6.3, color=cor)
    ax.set_xlim(0, len(colunas))
    ax.set_ylim(altura, -1.4)
    ax.axis("off")
    ax.set_title(titulo, fontsize=12, loc="left", pad=14)
    sm = plt.cm.ScalarMappable(cmap=cmap, norm=plt.Normalize(0, maximo))
    fig.colorbar(sm, ax=ax, fraction=0.012, pad=0.01, label=rotulo)
    fig.savefig(destino, dpi=150, bbox_inches="tight")
    plt.close(fig)


if __name__ == "__main__":
    main()
