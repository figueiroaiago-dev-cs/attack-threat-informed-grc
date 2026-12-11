# Relatório de lacunas: ransomware x NordMetal Componentes (empresa fictícia)

> Empresa, maturidade e evidências são **fictícias**. Os dados de ameaça vêm do MITRE ATT&CK v20.1 e o mapeamento para controles vem do Center for Threat-Informed Defense (CTID).

## 1. Resumo executivo

A NordMetal é uma metalúrgica fictícia de médio porte, com SAP S/4HANA na gestão e uma rede de chão de fábrica (OT). O perfil de ameaça usa os quatro operadores de ransomware que mais atingiram indústria em 2025: **Qilin, Akira, Play e INC Ransom**.

- Juntos, eles usam **85 técnicas** do ATT&CK. **Seis** delas aparecem nos quatro atores, entre elas criptografar dados (T1486), impedir a recuperação do sistema (T1490) e desligar ferramentas de defesa (T1685).
- Essas técnicas se ligam a **85 controles NIST 800-53**, que viram **38 controles do Anexo A da ISO 27001:2022**.
- A cobertura média dos controles da NordMetal contra essas técnicas é de **43%**.
- **24 das 85 técnicas** não têm mitigação preventiva no ATT&CK. Quase todas são de reconhecimento do ambiente (Discovery) e só podem ser **detectadas**. Sem SIEM, a empresa não vê o atacante nessa fase.

**Conclusão:** hoje a NordMetal dificilmente perceberia um ataque antes da criptografia, e o backup está no mesmo domínio que o atacante vai controlar. As quatro primeiras ações (MFA em VPN/RDP, redução de Domain Admins, cópia de backup offline e correção da VPN) cabem em 30 dias e atacam os vetores mais usados por esses grupos.

## 2. Método

1. **Perfil de ameaça:** técnicas ligadas aos grupos e softwares no ATT&CK v20.1 (`config/perfil_ameaca.json`). O peso de cada técnica é a quantidade de atores que a usam (1 a 4).
2. **Técnica → NIST 800-53:** mapeamento oficial do CTID, feito sobre o ATT&CK 16.1. Para técnicas criadas depois, o script segue o histórico do ATT&CK (`revoked-by`) até o ID antigo, ou usa a técnica-mãe.
3. **NIST → ISO 27001:2022:** tabela de equivalência feita pelo autor (`config/crosswalk_nist_iso27001.csv`). **Essa ponte é interpretação, não mapeamento oficial.**
4. **Maturidade:** nota de 0 a 3 para cada controle ISO (0 inexistente, 1 parcial, 2 implementado, 3 medido e monitorado).
5. **Cobertura da técnica** = média das maturidades dos controles ISO ligados a ela ÷ 3.
6. **Exposição residual** = peso × (1 − cobertura).
7. **Prioridade do controle** = soma, em todas as técnicas que ele cobre, de peso × (1 − maturidade/3).

| Origem do mapeamento NIST | Técnicas |
| --- | --- |
| Direto (CTID) | 53 |
| Via técnica-mãe | 5 |
| Via ID antigo (técnica renomeada no ATT&CK) | 3 |
| Sem mitigação preventiva: só detecção | 24 |

## 3. Top 10 riscos (técnicas com prevenção possível)

| # | Técnica | Atores | Cobertura | Exposição | Leitura de negócio |
| --- | --- | --- | --- | --- | --- |
| 1 | T1486 Data Encrypted for Impact | 4 | 42% | 2,30 | Parada de produção e do SAP; backup alcançável pela rede |
| 2 | T1490 Inhibit System Recovery | 4 | 44% | 2,26 | Apagam shadow copies e backups antes de criptografar |
| 3 | T1059.003 Windows Command Shell | 4 | 50% | 2,00 | Usuários e admins rodam scripts sem restrição |
| 4 | T1685 Disable or Modify Tools | 4 | 50% | 2,00 | Antivírus desligado sem ninguém perceber; sem EDR nos servidores |
| 5 | T1135 Network Share Discovery | 3 | 33% | 2,00 | Pastas de rede por departamento facilitam o mapeamento de dados |
| 6 | T1106 Native API | 3 | 43% | 1,71 | Execução direta no sistema, difícil de ver sem EDR |
| 7 | T1560.001 Archive via Utility | 3 | 44% | 1,67 | Dados compactados para roubo antes da extorsão |
| 8 | T1657 Financial Theft | 3 | 44% | 1,67 | Extorsão dupla: resgate + ameaça de vazar dados |
| 9 | T1078 Valid Accounts | 3 | 46% | 1,62 | Contas de terceiros sem expiração; VPN sem MFA |
| 10 | T1190 Exploit Public-Facing Application | 3 | 46% | 1,62 | Firewall e VPN com patch atrasado |

## 4. Pontos cegos de detecção

Estas técnicas não têm mitigação preventiva no ATT&CK. A defesa é monitorar (ISO 8.15 e 8.16), e a NordMetal tem maturidade 1 nos dois.

| Técnica | Atores | Exposição |
| --- | --- | --- |
| T1057 Process Discovery | 4 | 2,67 |
| T1083 File and Directory Discovery | 4 | 2,67 |
| T1018 Remote System Discovery | 3 | 2,00 |
| T1082 System Information Discovery | 3 | 2,00 |
| T1016 System Network Configuration Discovery | 2 | 1,33 |
| T1069.002 Domain Groups | 2 | 1,33 |

São justamente as técnicas mais comuns no meio do ataque, entre o acesso inicial e a criptografia. É a janela em que dá para agir.

## 5. Controles prioritários

| ISO 27001:2022 | Controle | Maturidade | Técnicas cobertas | Prioridade |
| --- | --- | --- | --- | --- |
| 8.16 | Monitoramento | 1 | 77 | 89,3 |
| 8.9 | Gestão de configuração | 1 | 56 | 65,3 |
| 8.19 | Instalação de software | 1 | 45 | 56,7 |
| 8.2 | Acessos privilegiados | 1 | 39 | 50,0 |
| 5.18 | Direitos de acesso | 1 | 32 | 39,3 |
| 5.3 | Segregação de funções | 1 | 27 | 32,0 |
| 8.22 | Segregação de redes | 1 | 29 | 29,3 |
| 8.5 | Autenticação segura | 1 | 25 | 28,0 |
| 8.8 | Gestão de vulnerabilidades | 1 | 23 | 27,3 |
| 8.15 | Registro de logs | 1 | 24 | 26,0 |

**Ajuste de julgamento:** o backup (8.13) aparece só em 22º, porque a métrica mede *amplitude* (quantas técnicas o controle cobre), não *impacto*. Mas contra ransomware o backup offline é a última linha de defesa, por isso entra no plano de 30 dias mesmo com nota baixa.

## 6. Plano de ação 30/60/90 dias

| Prazo | Ação | ISO | Técnicas que reduz | Dono sugerido |
| --- | --- | --- | --- | --- |
| 30 dias | MFA na VPN, no RDP e em contas de terceiros | 8.5 | T1078, T1133 | Infra |
| 30 dias | Reduzir as 11 contas Domain Admin para 3 e separar conta pessoal de conta administrativa | 8.2 | T1078.002, T1484.001, T1685 | Infra + Segurança |
| 30 dias | Cópia de backup offline ou imutável, fora do domínio, com teste de restauração do SAP | 8.13 | T1486, T1490 | Infra |
| 30 dias | Patch emergencial de firewall e VPN; prazo máximo para vulnerabilidade crítica exposta à internet | 8.8 | T1190 | Infra |
| 60 dias | Baseline de hardening (CIS) para servidores e estações, aplicado por GPO | 8.9 | T1059.003, T1047, T1112 | Infra |
| 60 dias | Tirar o administrador local dos usuários e criar lista de software autorizado | 8.19 | T1059.001, T1219 | Service Desk |
| 60 dias | EDR nos servidores, com alerta quando o agente for desligado | 8.7 | T1685, T1106 | Segurança |
| 60 dias | Revisão de acessos trimestral, incluindo AD e terceiros, e matriz SoD fora do SAP | 5.18 / 5.3 | T1078, T1657 | GRC |
| 90 dias | Centralizar logs (90 dias de retenção) em SIEM, com casos de uso para Discovery e T1490 | 8.15 / 8.16 | 24 técnicas de detecção | Segurança |
| 90 dias | Segmentar TI e OT com firewall interno e regras por necessidade | 8.22 | T1021.001, T1570 | Infra + Produção |
| 90 dias | Exercício de mesa com cenário de ransomware e atualização do plano de continuidade | 5.29 / 5.30 | T1486, T1489 | GRC + Diretoria |

## 7. Limitações

- **Mapeamento CTID está em ATT&CK 16.1** e o perfil em 20.1. Oito técnicas precisaram de fallback (técnica-mãe ou ID antigo).
- **A ponte NIST → ISO é minha.** Um controle NIST costuma cair em mais de um controle ISO e vice-versa. Vale validar com a tabela oficial do NIST (OLIR) antes de usar em auditoria.
- **Cobertura por média** dilui técnicas ligadas a muitos controles. T1078, por exemplo, se liga a 21 controles ISO, e um controle forte não compensa o MFA ausente.
- **Peso = quantidade de atores**, sem frequência real de uso nem impacto. É uma priorização simples, que se explica em uma frase.
- **Ameaças a OT** (ATT&CK for ICS) ficaram fora deste ciclo.
