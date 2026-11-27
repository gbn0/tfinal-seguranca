"""
Mensageiro seguro: demonstra os quatro pilares vistos em aula, cada um
garantido por um mecanismo diferente (sem redundância).

  Pilar                     Mecanismo                      Função/método
  ------------------------  -----------------------------  -----------------------------
  Troca de chave            Diffie-Hellman X25519 + HKDF   Usuario.chaves_de_sessao()
  Privacidade               AES-256 no modo CTR            cifrar() / decifrar()
  Integridade +             HMAC-SHA256 sobre o pacote     gerar_hmac() / verificar_hmac()
  Autenticidade             (Encrypt-then-MAC)
  Não repúdio               Assinatura digital Ed25519     Usuario.assinar() / verificar_assinatura()
  Não repetição (replay)    Id único por mensagem          Usuario.receber()
  Confiança nas chaves      Impressão digital SHA-256      impressao_digital()
  (contra man-in-the-middle) das chaves públicas

Por que Encrypt-then-MAC: o modo CTR só garante privacidade. Sem MAC, quem
está no meio poderia inverter bits do texto cifrado e os mesmos bits
inverteriam no texto claro. O HMAC calculado sobre o texto JÁ CIFRADO e
verificado ANTES de decifrar impede isso.

Todas as primitivas vêm da biblioteca `cryptography` (não implementamos
criptografia "na mão", que é a prática recomendada).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class MensagemRejeitada(Exception):
    """Levantada quando alguma verificação de segurança falha."""


# --------------------------------------------------------------------------
# Função hash: SHA-256
# --------------------------------------------------------------------------
def resumo(dados: bytes) -> str:
    """SHA-256: qualquer alteração de 1 bit muda ~50% dos bits do resumo."""
    return hashlib.sha256(dados).hexdigest()


def chave_publica_bytes(chave: Ed25519PublicKey | X25519PublicKey) -> bytes:
    return chave.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def impressao_digital(chave_assinatura: Ed25519PublicKey, chave_troca: X25519PublicKey) -> str:
    """'Número de segurança': SHA-256 das duas chaves públicas de um usuário.

    Alice e Bob comparam esse valor por um canal confiável (pessoalmente,
    por telefone, QR code). Se um atacante trocou as chaves públicas no meio
    do caminho (man-in-the-middle), as impressões digitais não batem.
    """
    h = resumo(chave_publica_bytes(chave_assinatura) + chave_publica_bytes(chave_troca))
    return " ".join(h[i : i + 4] for i in range(0, 32, 4)).upper()


# --------------------------------------------------------------------------
# Integridade + Autenticidade: HMAC-SHA256
# --------------------------------------------------------------------------
def gerar_hmac(chave: bytes, dados: bytes) -> bytes:
    return hmac.new(chave, dados, hashlib.sha256).digest()


def verificar_hmac(chave: bytes, dados: bytes, tag: bytes) -> bool:
    # compare_digest evita que o tempo da comparação revele quantos bytes batem
    return hmac.compare_digest(gerar_hmac(chave, dados), tag)


# --------------------------------------------------------------------------
# Privacidade: AES-256 no modo CTR
# --------------------------------------------------------------------------
def cifrar(chave: bytes, texto: bytes) -> bytes:
    """AES-CTR: cifra o contador (nonce, nonce+1, ...) e faz XOR com o texto.

    Vira uma cifra de fluxo: não precisa de padding e o cifrado tem o mesmo
    tamanho do texto. O nonce NUNCA pode se repetir com a mesma chave.
    """
    nonce = os.urandom(16)  # valor inicial do contador (128 bits)
    enc = Cipher(algorithms.AES(chave), modes.CTR(nonce)).encryptor()
    return nonce + enc.update(texto) + enc.finalize()


def decifrar(chave: bytes, pacote: bytes) -> bytes:
    """No CTR, decifrar é a mesma operação de cifrar (XOR com o fluxo).

    Atenção: o CTR sozinho NÃO detecta adulteração nem chave errada; ele
    sempre devolve algum resultado. Por isso o HMAC é verificado antes.
    """
    nonce, ct = pacote[:16], pacote[16:]
    dec = Cipher(algorithms.AES(chave), modes.CTR(nonce)).decryptor()
    return dec.update(ct) + dec.finalize()


# --------------------------------------------------------------------------
# Não repúdio: assinatura digital Ed25519
# --------------------------------------------------------------------------
def verificar_assinatura(chave_publica: Ed25519PublicKey, dados: bytes, assinatura: bytes) -> bool:
    try:
        chave_publica.verify(assinatura, dados)
        return True
    except InvalidSignature:
        return False


Log = Callable[[str], None]


def _sem_log(_: str) -> None:
    pass


def _curto(s: str, n: int = 40) -> str:
    return s if len(s) <= n else s[:n] + "..."


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


# --------------------------------------------------------------------------
# Usuário do mensageiro
# --------------------------------------------------------------------------
@dataclass
class Usuario:
    nome: str

    def __post_init__(self) -> None:
        self._assinatura = Ed25519PrivateKey.generate()  # identidade de longo prazo
        self._troca = X25519PrivateKey.generate()  # para combinar chave simétrica
        self._ids_recebidos: set[str] = set()  # proteção contra repetição (replay)

    # Chaves públicas (podem ser divulgadas)
    @property
    def chave_assinatura(self) -> Ed25519PublicKey:
        return self._assinatura.public_key()

    @property
    def chave_troca(self) -> X25519PublicKey:
        return self._troca.public_key()

    @property
    def impressao_digital(self) -> str:
        return impressao_digital(self.chave_assinatura, self.chave_troca)

    def assinar(self, dados: bytes) -> bytes:
        return self._assinatura.sign(dados)

    def chaves_de_sessao(self, outro: X25519PublicKey) -> tuple[bytes, bytes]:
        """Diffie-Hellman X25519 + HKDF -> (chave AES, chave HMAC).

        Os dois lados chegam às mesmas chaves sem nunca enviá-las. Usamos
        chaves diferentes para cifrar e autenticar (boa prática).
        """
        segredo = self._troca.exchange(outro)
        material = HKDF(
            algorithm=hashes.SHA256(), length=64, salt=None, info=b"tp-segsis mensageiro v2"
        ).derive(segredo)
        return material[:32], material[32:]

    # ------------------------------------------------------------------
    def enviar(
        self, destinatario_troca: X25519PublicKey, texto: str, log: Log | None = None
    ) -> str:
        """Monta o pacote JSON que trafegaria pela rede.

        `log` (opcional) recebe uma linha por etapa, usado pela demonstração.
        """
        log = log or _sem_log
        k_aes, k_mac = self.chaves_de_sessao(destinatario_troca)
        log(f"Texto original:            {texto!r}")

        # id aleatório por mensagem: protegido pelo HMAC e pela assinatura,
        # permite ao destinatário recusar mensagens repetidas (replay)
        cabecalho = json.dumps({"de": self.nome, "id": os.urandom(8).hex()}).encode()
        assinatura = self.assinar(cabecalho + texto.encode())  # 1. não repúdio
        log(f"1. Assina (Ed25519):       {_curto(assinatura.hex())}")
        corpo = json.dumps({"texto": texto, "assinatura": _b64(assinatura)}).encode()

        cifrado = cifrar(k_aes, corpo)  # 2. privacidade
        log(f"2. Cifra (AES-256-CTR):    {_curto(_b64(cifrado))}")
        tag = gerar_hmac(k_mac, cabecalho + cifrado)  # 3. integridade + autenticidade
        log(f"3. HMAC-SHA256:            {_curto(_b64(tag))}")

        return json.dumps(
            {"cabecalho": _b64(cabecalho), "cifrado": _b64(cifrado), "hmac": _b64(tag)},
            indent=2,
        )

    def receber(self, remetente: "Contato", pacote_json: str, log: Log | None = None) -> dict:
        """Valida tudo, na ordem certa, antes de aceitar a mensagem."""
        log = log or _sem_log
        pacote = json.loads(pacote_json)
        cabecalho = _unb64(pacote["cabecalho"])
        cifrado = _unb64(pacote["cifrado"])
        tag = _unb64(pacote["hmac"])

        k_aes, k_mac = self.chaves_de_sessao(remetente.chave_troca)
        relatorio: dict = {}

        # 1. Integridade + autenticidade: HMAC ANTES de decifrar
        if not verificar_hmac(k_mac, cabecalho + cifrado, tag):
            log("1. Confere HMAC:           FALHOU")
            raise MensagemRejeitada("integridade/autenticidade: HMAC não confere")
        log("1. Confere HMAC:           ok (pacote íntegro e autêntico)")
        relatorio["integridade + autenticidade (HMAC-SHA256)"] = "ok"

        # 2. Não repetição: o id (autenticado pelo HMAC) não pode ter sido visto
        meta = json.loads(cabecalho)
        if meta["id"] in self._ids_recebidos:
            log(f"2. Confere repetição:      FALHOU (id {meta['id']} já recebido)")
            raise MensagemRejeitada("repetição: mensagem já recebida antes (replay)")
        log(f"2. Confere repetição:      ok (id {meta['id']} é novo)")

        # 3. Privacidade: só decifra o que já foi autenticado
        corpo = json.loads(decifrar(k_aes, cifrado))
        log(f"3. Decifra (AES-256-CTR):  {corpo['texto']!r}")
        relatorio["privacidade (AES-256-CTR)"] = "ok"

        # 4. Não repúdio: assinatura do remetente
        texto = corpo["texto"]
        if not verificar_assinatura(
            remetente.chave_assinatura, cabecalho + texto.encode(), _unb64(corpo["assinatura"])
        ):
            log(f"4. Confere assinatura:     FALHOU (não foi assinada por {remetente.nome})")
            raise MensagemRejeitada("não repúdio: assinatura inválida")
        log(f"4. Confere assinatura:     ok (escrita por {remetente.nome})")
        relatorio["não repúdio (Ed25519)"] = "ok"

        self._ids_recebidos.add(meta["id"])  # só registra mensagens aceitas
        relatorio["de"] = meta["de"]
        relatorio["texto"] = texto
        return relatorio


@dataclass
class Contato:
    """O que um usuário sabe sobre o outro: apenas as chaves PÚBLICAS."""

    nome: str
    chave_assinatura: Ed25519PublicKey
    chave_troca: X25519PublicKey

    @classmethod
    def de(cls, u: Usuario) -> "Contato":
        return cls(u.nome, u.chave_assinatura, u.chave_troca)

    @property
    def impressao_digital(self) -> str:
        return impressao_digital(self.chave_assinatura, self.chave_troca)
