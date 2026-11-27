"""
Demonstração Trabalho Final de Segurança de Sistemas.

Caso 1: fluxo normal, etapa por etapa.
Casos 2 a 6: cada um faz uma verificação diferente falhar.

Execute:  python demo.py
"""

from __future__ import annotations

import base64
import json
import os
import sys

sys.path.insert(0, "src")

from mensageiro import (  # noqa: E402
    Contato,
    MensagemRejeitada,
    Usuario,
    chave_publica_bytes,
    cifrar,
    gerar_hmac,
)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def caso(t: str) -> None:
    print("\n" + "=" * 70 + f"\n {t}\n" + "=" * 70)


def etapa(t: str) -> None:
    print(f"\n--- {t} " + "-" * (64 - len(t)))


def log(linha: str) -> None:
    print("  " + linha)


def receber(bob: Usuario, remetente: Contato, pacote: str,
            titulo: str = "Bob recebe, valida e decifra") -> None:
    etapa(titulo)
    try:
        msg = bob.receber(remetente, pacote, log)
        log(f"MENSAGEM ACEITA: {msg['texto']!r}")
    except MensagemRejeitada as e:
        log(f"MENSAGEM REJEITADA: {e}")


def main() -> None:
    alice, bob, eva = Usuario("Alice"), Usuario("Bob"), Usuario("Eva")
    contato_alice = Contato.de(alice)  # o que o Bob sabe da Alice

    # ------------------------------------------------------------------
    caso("CASO 1: fluxo normal")

    etapa("Troca de chaves (Diffie-Hellman X25519)")
    log(f"Alice envia sua chave pública: {chave_publica_bytes(alice.chave_troca).hex()[:32]}...")
    log(f"Bob envia sua chave pública:   {chave_publica_bytes(bob.chave_troca).hex()[:32]}...")
    ka, _ = alice.chaves_de_sessao(bob.chave_troca)
    kb, _ = bob.chaves_de_sessao(alice.chave_troca)
    log(f"Chave calculada pela Alice:    {ka.hex()[:32]}...")
    log(f"Chave calculada pelo Bob:      {kb.hex()[:32]}...")
    log(f"Iguais: {ka == kb}")

    etapa("Impressão digital (SHA-256 das chaves públicas)")
    log(f"Alice vê para o Bob:  {Contato.de(bob).impressao_digital}")
    log(f"Bob diz que é:        {bob.impressao_digital}")
    log(f"Confere: {Contato.de(bob).impressao_digital == bob.impressao_digital}")

    etapa("Alice cifra e envia")
    pacote = alice.enviar(bob.chave_troca, "Oi Bob, a reunião é às 14h.", log)

    etapa("Pacote na rede")
    print("  " + pacote.replace("\n", "\n  "))

    receber(bob, contato_alice, pacote)

    # ------------------------------------------------------------------
    caso("CASO 2: pacote alterado no caminho")
    etapa("Alguém no meio altera 1 byte do cifrado")
    p = json.loads(pacote)
    cifrado = bytearray(base64.b64decode(p["cifrado"]))
    cifrado[20] ^= 0x01  # inverte 1 bit logo após o nonce (16 bytes)
    p["cifrado"] = base64.b64encode(bytes(cifrado)).decode()
    original, alterado = json.loads(pacote)["cifrado"][:40], p["cifrado"][:40]
    log(f"Original:  {original}...")
    log(f"Alterado:  {alterado}...")
    log("           " + "".join("^" if a != b else " " for a, b in zip(original, alterado)))
    receber(bob, contato_alice, json.dumps(p))

    # ------------------------------------------------------------------
    caso("CASO 3: impostor (Eva se passa pela Alice)")
    etapa("Eva envia uma mensagem dizendo ser a Alice")
    log("Eva não tem a chave privada da Alice, então não chega à chave de sessão Alice-Bob")
    falso = eva.enviar(bob.chave_troca, "Sou a Alice, me passa a senha.")
    receber(bob, contato_alice, falso)

    # ------------------------------------------------------------------
    caso("CASO 4: Bob forja uma mensagem \"da Alice\"")
    etapa("Bob monta um pacote como se fosse da Alice")
    log("Bob TEM a chave de sessão (é compartilhada), então gera um HMAC válido...")
    log("...mas NÃO tem a chave privada de assinatura da Alice.")
    k_aes, k_mac = bob.chaves_de_sessao(alice.chave_troca)
    texto = "Eu, Alice, devo R$ 500 ao Bob."
    cab = json.dumps({"de": "Alice", "id": os.urandom(8).hex()}).encode()
    assin = bob.assinar(cab + texto.encode())  # a única assinatura que ele consegue fazer
    corpo = json.dumps({"texto": texto, "assinatura": base64.b64encode(assin).decode()}).encode()
    cif = cifrar(k_aes, corpo)
    forjado = json.dumps({
        "cabecalho": base64.b64encode(cab).decode(),
        "cifrado": base64.b64encode(cif).decode(),
        "hmac": base64.b64encode(gerar_hmac(k_mac, cab + cif)).decode(),
    })
    receber(bob, contato_alice, forjado, "Verificação do pacote forjado")
    log("-> O HMAC passou, mas só a assinatura prova autoria: isso é o não repúdio.")

    # ------------------------------------------------------------------
    caso("CASO 5: repetição (replay) da mensagem do caso 1")
    etapa("Alguém capturou o pacote válido do caso 1 e reenvia")
    log("O pacote é idêntico e legítimo, mas o Bob já recebeu esse id.")
    receber(bob, contato_alice, pacote)

    # ------------------------------------------------------------------
    caso("CASO 6: man-in-the-middle na troca de chaves")
    etapa("Eva troca a chave pública do Bob pela dela no caminho")
    bob_falso = Contato("Bob", eva.chave_assinatura, eva.chave_troca)  # o que a Alice recebeu
    log(f"Alice vê para o Bob:  {bob_falso.impressao_digital}")
    log(f"Bob diz que é:        {bob.impressao_digital}")
    confere = bob_falso.impressao_digital == bob.impressao_digital
    log(f"Confere: {confere}")
    if not confere:
        log("ATAQUE DETECTADO: Alice não envia nada usando essa chave.")
    print()


if __name__ == "__main__":
    main()
