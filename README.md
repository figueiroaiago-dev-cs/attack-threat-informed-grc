# Threat-informed GRC: ransomware x indústria com MITRE ATT&CK

Este laboratório transforma inteligência de ameaças em plano de ação de GRC. Ele pega as técnicas que os grupos de ransomware mais ativos contra indústria usam de verdade e cruza com os controles de uma empresa fictícia. O resultado responde a uma pergunta que a diretoria entende: **"onde a gente está exposto e o que corrigir primeiro?"**

> ⚠️ A empresa **NordMetal Componentes** e todas as notas de maturidade são **fictícias**. Os dados de ameaça são públicos (MITRE ATT&CK v20.1).

![Exposição residual da NordMetal](output/heatmap_exposicao_residual.png)

## Contexto

Manufatura foi o setor mais atacado por ransomware em 2025. Segundo a Dragos, **Qilin, Akira, Play e INC Ransom** responderam por cerca de 40% dos incidentes contra organizações industriais no 3º trimestre. No Brasil, o Akira aparece entre os principais responsáveis pelos ataques à indústria de alimentos e bebidas no início de 2025, e o Qilin responde por cerca de 30% das vítimas na América Latina (SOCRadar).

Em GRC, avaliação de controles costuma ser feita "pela norma", sem perguntar contra quem o controle protege. A abordagem *threat-informed defense* inverte isso: parte do comportamento real do atacante.

## Objetivo

1. Montar o perfil de ameaça desses 4 atores no ATT&CK.
2. Ligar cada técnica a controles **NIST SP 800-53** (mapeamento oficial do CTID) e depois à **ISO/IEC 27001:2022**.
3. Medir a cobertura de uma empresa fictícia e priorizar o que corrigir.
4. Entregar o resultado em formato de auditoria: relatório de lacunas e plano 30/60/90 dias.

## O que fiz

```mermaid
flowchart LR
    A[ATT&CK v20.1<br/>STIX] -->|técnicas dos 4 atores| B[Perfil de ameaça<br/>85 técnicas]
    B -->|CTID| C[NIST 800-53<br/>85 controles]
    C -->|tabela de equivalência| D[ISO 27001:2022<br/>38 controles]
    E[Maturidade<br/>NordMetal fictícia] --> F
    D --> F[Cobertura e<br/>exposição residual]
    F --> G[Camadas do Navigator<br/>heatmaps, CSVs]
    F --> H[Relatório de lacunas<br/>plano 30/60/90]
```

- **`scripts/baixar_dados.py`** baixa a base STIX do ATT&CK e o mapeamento ATT&CK → NIST 800-53 do Center for Threat-Informed Defense.
- **`scripts/pipeline.py`** lê tudo, cruza as bases e gera as saídas. Usa só a biblioteca padrão do Python e o matplotlib.
- **`config/`** guarda o que é decisão humana: perfil de ameaça, tabela NIST → ISO e autoavaliação da empresa fictícia.
- **`docs/relatorio_lacunas.md`** é o relatório para a gestão.

## Decisões

| Decisão | Por quê |
| --- | --- |
| Usar 4 atores em vez de "ransomware em geral" | Um perfil concreto prioriza melhor. Os 4 escolhidos lideram os ataques a indústria em 2025, com fonte. |
| Peso = quantos atores usam a técnica | Simples de explicar para quem não é técnico. Técnica usada pelos 4 pesa mais. |
| NIST 800-53 como etapa intermediária | É o único mapeamento oficial e mantido para ATT&CK. A ISO entra depois porque é a norma que empresas brasileiras certificam. |
| Seguir o histórico do ATT&CK nas técnicas renomeadas | O mapeamento do CTID está na versão 16.1. A versão 20 reorganizou técnicas como "Disable or Modify Tools" (T1562.001 → T1685), e o script segue o `revoked-by` em vez de descartar a técnica. |
| Separar "prevenção" de "só detecção" | 24 técnicas, quase todas de Discovery, não têm mitigação preventiva. Misturar as duas listas faria o top 10 ser só reconhecimento de rede. |
| Colocar o backup no plano de 30 dias mesmo com prioridade calculada baixa | A métrica mede amplitude, não impacto. Contra ransomware, o backup offline é a última linha de defesa. Os números orientam, mas não substituem o julgamento. |

## Resultado

- **85 técnicas** no perfil; **6** usadas pelos 4 atores, entre elas T1486 (criptografar dados), T1490 (impedir recuperação) e T1685 (desligar defesas).
- **Cobertura média de 43%** dos controles da NordMetal contra essas técnicas.
- **Controles mais urgentes:** 8.16 Monitoramento, 8.9 Gestão de configuração, 8.19 Instalação de software e 8.2 Acessos privilegiados.
- **Plano 30/60/90** com 11 ações, dono e técnicas que cada uma reduz. Veja o [relatório completo](docs/relatorio_lacunas.md).

![Perfil de ameaça](output/heatmap_perfil_ameaca.png)

### Saídas

| Arquivo | O que é |
| --- | --- |
| `output/camada_perfil_ameaca.json` | Camada do ATT&CK Navigator: técnicas por número de atores |
| `output/camada_exposicao_residual.json` | Camada do Navigator: exposição depois dos controles |
| `output/tecnicas.csv` | As 85 técnicas com atores, mitigações, NIST, ISO, cobertura e exposição |
| `output/controles_prioridade.csv` | Os 38 controles ISO ordenados por prioridade |
| `output/resumo.json` | Números consolidados |

Para ver as camadas: abra o [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), clique em *Open Existing Layer* → *Upload from local* e escolha um dos JSON.

## Como rodar

Requer Python 3.10 ou mais novo.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python scripts/baixar_dados.py   # ~57 MB em data/
python scripts/pipeline.py       # gera output/
```

Para testar outra empresa, edite `config/maturidade_empresa.csv`. Para outro perfil de ameaça, troque os IDs em `config/perfil_ameaca.json`.

## Limitações

- **A tabela NIST → ISO 27001 é interpretação minha**, não mapeamento oficial. Para uso em auditoria, valide com a referência do NIST (OLIR).
- O mapeamento do CTID está no ATT&CK 16.1. Oito técnicas precisaram de fallback (técnica-mãe ou ID antigo).
- A cobertura é a média dos controles ligados à técnica. Isso dilui casos como T1078 (contas válidas), ligada a 21 controles, em que a falta de MFA pesa mais que os outros juntos.
- O Qilin aparece no ATT&CK só como software (S1242), sem grupo próprio.
- Ameaças específicas de OT (ATT&CK for ICS) ficaram fora deste ciclo.

## Próximos passos

- [ ] Incluir a matriz **ATT&CK for ICS** para o chão de fábrica da empresa fictícia.
- [ ] Ponderar o peso pela frequência real de uso de cada técnica, além da quantidade de atores.
- [ ] Ligar as 24 técnicas de "só detecção" a regras Sigma e testar no laboratório de SIEM (Graylog/Wazuh).
- [ ] Trocar a média por "controle mais fraco" nas técnicas com controle crítico, como MFA em T1078.

## Fontes

- MITRE ATT&CK Enterprise v20.1: <https://attack.mitre.org>
- Center for Threat-Informed Defense, Mappings Explorer (NIST 800-53 rev5): <https://center-for-threat-informed-defense.github.io/mappings-explorer/>
- Dragos, *Industrial Ransomware Analysis Q3 2025*: <https://www.dragos.com/blog/dragos-industrial-ransomware-analysis-q3-2025>
- SOCRadar, *Top Cyber Threat Actors Targeting Brazil*: <https://socradar.io/blog/top-cyber-threat-actors-targeting-brazil/>
- Sophos, *The State of Ransomware in Manufacturing and Production 2025*: <https://www.sophos.com/en-us/blog/the-state-of-ransomware-in-manufacturing-and-production-2025>

---

Feito por **Iago Figueirôa Soares**, estudante de Segurança da Informação na CESAR School.
