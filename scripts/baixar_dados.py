"""Baixa as duas bases públicas usadas no laboratório para a pasta data/.

- MITRE ATT&CK Enterprise (STIX 2.1), versão 20.1
- Mapeamento ATT&CK -> NIST SP 800-53 rev5 do Center for Threat-Informed Defense (ATT&CK 16.1)
"""
from pathlib import Path
from urllib.request import urlretrieve

RAIZ = Path(__file__).resolve().parent.parent
DATA = RAIZ / "data"

FONTES = {
    "enterprise-attack-20.1.json": (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack-20.1.json"
    ),
    "nist_800_53-rev5_attack-16.1-enterprise.json": (
        "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/"
        "mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/"
        "nist_800_53-rev5_attack-16.1-enterprise.json"
    ),
}


def main() -> None:
    DATA.mkdir(exist_ok=True)
    for nome, url in FONTES.items():
        destino = DATA / nome
        if destino.exists():
            print(f"já existe: {destino.name}")
            continue
        print(f"baixando {destino.name} ...")
        urlretrieve(url, destino)
    print("pronto")


if __name__ == "__main__":
    main()
