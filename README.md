# Segurança de autenticação: força bruta e detecção

Projeto educacional desenvolvido para o desafio de cibersegurança da DIO. O objetivo é estudar ataques contra mecanismos de autenticação em FTP, aplicações web e SMB, compreender o papel de ferramentas de auditoria como o Medusa e explorar a identificação de comportamentos suspeitos sob a perspectiva de Blue Team.

> **Escopo desta entrega:** estudo documental com uma demonstração prática e reproduzível de detecção em logs sintéticos. O laboratório com Kali Linux, Metasploitable 2 e DVWA está planejado, mas não foi executado nesta versão. Nenhum serviço real foi atacado e nenhuma credencial real foi utilizada.

## 1. Fundamentos

A autenticação verifica a identidade de uma entidade antes de permitir o acesso. Quando ela depende de senhas previsíveis e não possui controles adequados contra tentativas repetidas, torna-se suscetível a ataques de adivinhação de credenciais.

| Técnica | Descrição | Exemplo conceitual |
| --- | --- | --- |
| Força bruta exaustiva | Explora sistematicamente um espaço de combinações possíveis. | Diversas combinações contra uma conta. |
| Ataque de dicionário | Usa uma lista previamente definida de candidatos a senha (wordlist). | Candidatos fictícios destinados a um laboratório. |
| Password spraying | Verifica uma senha ou um conjunto pequeno de senhas contra várias contas. | Uma senha de teste para múltiplas identidades fictícias. |
| Credential stuffing | Reutiliza pares de credenciais obtidos anteriormente. | Reutilização de senha entre sistemas; não simulado neste projeto. |

No MITRE ATT&CK, essas técnicas pertencem ao grupo **T1110 (Brute Force)**. A adivinhação de senhas por interação com um serviço corresponde à subcategoria **T1110.001 (Password Guessing)**, enquanto o password spraying corresponde à **T1110.003**. Isso difere da quebra de hashes offline, classificada como T1110.002.

## 2. Laboratório proposto

| Componente | Finalidade |
| --- | --- |
| Kali Linux | Máquina de auditoria, com ferramentas para avaliar a segurança de serviços. |
| Metasploitable 2 | VM intencionalmente vulnerável para experimentação autorizada. |
| DVWA | Aplicação web vulnerável para estudar controles de segurança. |
| Medusa | Ferramenta modular de auditoria de autenticação em serviços de rede. |
| Nmap | Inventário de serviços disponíveis no laboratório. |
| Virtual Machine Manager (QEMU/KVM) ou VirtualBox | Virtualização e isolamento das máquinas. |
| Python | Análise offline de eventos de autenticação nesta entrega. |

Topologia proposta:

```mermaid
flowchart LR
    subgraph LAB["Rede virtual isolada — sem encaminhamento externo"]
        K["Kali Linux<br/>Auditoria autorizada"]
        M["Metasploitable 2<br/>FTP e SMB"]
        W["DVWA<br/>Autenticação web"]
        K --- M
        K --- W
    end
    M -. "Logs exportados" .-> A["Análise offline em Python"]
    W -. "Logs exportados" .-> A
```

A aplicação DVWA poderá ser hospedada na VM vulnerável se houver compatibilidade com a versão instalada, ou em outra VM isolada. Para impedir exposição acidental, deve-se evitar adaptadores em modo bridge para a rede física, encaminhamentos de portas e acesso externo à máquina vulnerável. Uma rede host-only ou uma rede virtual isolada do KVM atende ao objetivo, desde que suas configurações sejam verificadas.

Antes de realizar qualquer teste futuro: confirmar a autorização, inventariar somente os serviços do laboratório, validar a ausência de exposição externa, criar contas fictícias exclusivas para os testes, preparar snapshots e habilitar a coleta de eventos.

## 3. Cenários estudados

### FTP — transferência de arquivos

O FTP geralmente utiliza a porta TCP 21 para seu canal de controle. Credenciais fracas podem permitir acesso indevido a arquivos, conforme as permissões do usuário. O protocolo FTP convencional não fornece criptografia por padrão.

- **Risco:** tentativa sistemática de autenticação contra uma conta, seguida de acesso indevido caso uma senha seja descoberta.
- **Evidência a investigar:** rejeições de autenticação repetidas, eventual sucesso subsequente, contas acessadas e registros de transferências.
- **Mitigação:** senhas longas e únicas, restrições de acesso, limitação de autenticações e substituição do FTP convencional por opções seguras, como SFTP, quando possível.
- **Situação:** cenário documentado; teste de rede pendente.

### Web — DVWA

Um formulário de login precisa validar as credenciais no servidor. A ausência de limitação de tentativas e respostas que distinguem contas inexistentes de senhas incorretas pode facilitar o abuso do mecanismo de login.

- **Risco:** múltiplas requisições de autenticação com candidatos a senha.
- **Evidência a investigar:** eventos de autenticação no aplicativo, padrões de falhas e criação de sessões. Códigos HTTP isoladamente não provam que o login funcionou.
- **Mitigação:** limitação de tentativas por critérios apropriados, MFA quando disponível, respostas de erro genéricas e registro de eventos sem gravar segredos.
- **Situação:** cenário documentado; teste de rede pendente.

### SMB — compartilhamento de arquivos

O SMB é usado para compartilhamento de arquivos e outros recursos de rede, normalmente pela porta TCP 445. Serviços legados podem utilizar NetBIOS na porta TCP 139. O conhecimento dos nomes das contas pode ampliar o risco de tentativas de adivinhação de credenciais contra múltiplos usuários.

- **Risco:** exposição de identidades e tentativas distribuídas entre contas; eventual acesso a compartilhamentos, conforme permissões.
- **Evidência a investigar:** falhas de autenticação envolvendo diferentes usuários, origem das conexões e acessos a recursos.
- **Mitigação:** limitar exposição de SMB, desabilitar versões legadas desnecessárias, aplicar menor privilégio, revisar políticas de credenciais e monitorar eventos de autenticação.
- **Situação:** cenário documentado; teste de rede pendente.

## 4. Demonstração prática: detecção em logs

A implementação incluída analisa eventos locais no formato CSV. Ela não envia requisições, não tenta autenticar em serviços e não conhece as senhas utilizadas. Os registros foram construídos para representar três padrões suspeitos (FTP, Web e SMB) e um padrão de uso normal.

Campos utilizados:

| Campo | Significado |
| --- | --- |
| timestamp | Instante do evento em ISO 8601 com fuso horário. |
| source | Origem representada por endereço de documentação fictício. |
| service | Serviço associado ao evento. |
| user | Identidade fictícia. |
| result | Resultado da autenticação: failure ou success. |

O detector implementa duas heurísticas em uma janela móvel de cinco minutos:

- **Possível T1110.001:** cinco falhas da mesma origem, no mesmo serviço, contra uma conta.
- **Possível T1110.003:** falhas da mesma origem, no mesmo serviço, envolvendo quatro ou mais contas distintas.

Os limiares são escolhas didáticas, não padrões universais. O programa emite no máximo um alerta por agrupamento e técnica em cada execução. Para uso em produção, seriam necessários normalização de eventos, deduplicação temporal mais robusta, avaliação de falsos positivos e correlação com dados adicionais.

### Como reproduzir

Requisito: Python 3.8 ou posterior. Não há dependências externas.

Na raiz do repositório:

```bash
python3 scripts/analyze_auth.py examples/auth_events.csv
python3 -m unittest discover -s tests -v
```

No Windows, se necessário, usar `py` em lugar de `python3`.

### Resultado obtido

O analisador foi executado sobre os dados sintéticos incluídos no repositório, produzindo:

| Serviço | Eventos | Falhas | Sucessos | Alertas |
| --- | ---: | ---: | ---: | ---: |
| FTP | 6 | 5 | 1 | 1 |
| Web | 7 | 6 | 1 | 1 |
| SMB | 4 | 4 | 0 | 1 |
| **Total** | **17** | **15** | **2** | **3** |

A saída completa está disponível em [examples/analysis_output.txt](examples/analysis_output.txt) e os dados utilizados estão em [examples/auth_events.csv](examples/auth_events.csv).

Os dois testes automatizados passaram: o primeiro confirma a identificação dos três padrões esperados e a ausência de alerta para o usuário normal; o segundo verifica que falhas espaçadas fora da janela de correlação não geram alerta de adivinhação pelo critério implementado.

**Interpretação:** a sequência fictícia de FTP possui um sucesso após cinco falhas e merece investigação. O sucesso isoladamente não prova comprometimento. O alerta SMB indica tentativas contra várias contas, mas não comprova que a mesma senha foi utilizada. Os registros são sintéticos e não representam evidência de exploração real.

### Resposta a um alerta

1. Validar os eventos originais e identificar o ativo e as contas envolvidas.
2. Correlacionar autenticações bem-sucedidas, histórico de uso e registros de acesso.
3. Avaliar a necessidade de conter o acesso e proteger as contas afetadas conforme os procedimentos da organização.
4. Preservar evidências e investigar o possível impacto.
5. Ajustar os controles e regras de detecção com base nas conclusões.

## 5. Plano de validação futura e mitigação

A próxima versão prevê a montagem das VMs isoladas e a comparação de eventos gerados por autenticações autorizadas em contas fictícias antes e depois da aplicação de controles.

| Controle | Critério de validação futuro |
| --- | --- |
| Senhas únicas e robustas | Contas de teste sem credenciais triviais ou reutilizadas. |
| Limitação de tentativas | Repetidas falhas deixam de ser processadas livremente. |
| Bloqueio temporário, quando adequado | Bloqueio e recuperação verificados sem indisponibilizar usuários legítimos. |
| MFA, quando suportada | A senha isolada não autoriza uma sessão. |
| Mensagens genéricas | Respostas externas não revelam desnecessariamente a existência da conta. |
| Segmentação | A VM vulnerável não está acessível pela internet ou rede doméstica. |
| Monitoramento | Falhas, sucessos relevantes e eventos de múltiplas contas são auditáveis. |

Nenhum controle acima foi validado nas VMs nesta entrega. As capturas de tela e registros reais serão incorporados apenas após a execução do laboratório.

## 6. Estrutura

```text
.
├── README.md
├── examples/
│   ├── auth_events.csv
│   └── analysis_output.txt
├── scripts/
│   └── analyze_auth.py
└── tests/
    └── test_analyze_auth.py
```

## 7. Conclusão

Ataques de adivinhação de credenciais evidenciam que a proteção de contas depende de controles complementares: políticas de senha, proteção do fluxo de autenticação, segmentação, auditoria e investigação. A análise dos registros sintéticos demonstra como padrões podem ser correlacionados para produzir sinais úteis a uma equipe SOC, sem confundi-los com confirmação de incidente.

A implementação prática e os testes unitários validam apenas as regras de detecção propostas. A execução de testes autorizados com Medusa e a coleta de logs genuínos permanecem como evolução do projeto.

## Referências

- [MITRE ATT&CK — T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK — T1110.003: Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [OWASP — Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [Kali Linux — Medusa](https://www.kali.org/tools/medusa/)
- [Rapid7 — Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2/)
- [DVWA — Repositório oficial](https://github.com/digininja/DVWA)
- [Nmap — Documentação oficial](https://nmap.org/book/)
