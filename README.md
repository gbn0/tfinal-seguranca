# Os 4 pilares na prática

Trabalho Prático de Segurança de Sistemas.

Simulação de Alice enviando uma mensagem a Bob por um canal inseguro, onde
cada mecanismo visto em aula cumpre um papel diferente, sem redundância:

| Papel                         | Mecanismo                      | Onde no código                                 |
| ----------------------------- | ------------------------------ | ---------------------------------------------- |
| Troca de chave                | Diffie-Hellman X25519 + HKDF   | `Usuario.chaves_de_sessao()`                   |
| Privacidade                   | AES-256 no modo **CTR**        | `cifrar()` / `decifrar()`                      |
| Integridade + Autenticidade   | HMAC-SHA256 (Encrypt-then-MAC) | `gerar_hmac()` / `verificar_hmac()`            |
| Não repúdio                   | Assinatura digital Ed25519     | `Usuario.assinar()` / `verificar_assinatura()` |
| Confiança nas chaves públicas | Impressão digital SHA-256      | `impressao_digital()`                          |
| Não repetição (replay)        | Id único por mensagem          | `Usuario.receber()`                            |

## Requisitos

- Python 3.10 ou superior
- Biblioteca [`cryptography`](https://cryptography.io)

## Instalação

```powershell
pip install -r requirements.txt
```

Python é interpretado, então não há etapa de compilação.

## Execução da demonstração

```powershell
python demo.py
```

A demo executa seis casos. O primeiro é o fluxo normal, e cada um dos outros faz uma
verificação diferente falhar:

| Caso | Situação                                                                                                            | Verificação que falha     |
| ---- | ------------------------------------------------------------------------------------------------------------------- | ------------------------- |
| 1    | **Fluxo normal**: troca de chaves, impressão digital, Alice assina, cifra e gera o HMAC; Bob confere tudo e decifra | nenhuma (mensagem aceita) |
| 2    | 1 byte do cifrado é alterado no caminho                                                                             | HMAC                      |
| 3    | Eva, sem a chave de sessão, se passa pela Alice                                                                     | HMAC                      |
| 4    | Bob, que tem a chave de sessão, forja uma mensagem "da Alice"                                                       | Assinatura (não repúdio)  |
| 5    | O pacote válido do caso 1 é capturado e reenviado                                                                   | Repetição (replay)        |
| 6    | Eva troca a chave pública do Bob na troca de chaves                                                                 | Impressão digital (MITM)  |

## Estrutura

```
tp-mensageiro-seguro/
├── src/mensageiro.py        # implementação (primitivas + Usuario/Contato)
├── demo.py                  # demonstração para a apresentação
├── requirements.txt
└── README.md
```

## Formato do pacote

```json
{
  "cabecalho": "base64({\"de\": \"Alice\", \"id\": \"<aleatório>\"})",
  "cifrado": "base64(nonce || AES-256-CTR(texto + assinatura))",
  "hmac": "base64(HMAC-SHA256(cabecalho || cifrado))"
}
```

O destinatário verifica, nesta ordem: **HMAC → repetição → decifra (CTR) → assinatura**.
Qualquer falha gera `MensagemRejeitada`.
