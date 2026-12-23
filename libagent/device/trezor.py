"""TREZOR-related code (see https://trezor.io/)."""

import logging

from trezorlib.btc import get_public_node
from trezorlib.client import PassphraseSetting, get_default_client
from trezorlib.exceptions import TrezorFailure
from trezorlib.messages import Capability, IdentityType
from trezorlib.misc import get_ecdh_session_key, sign_identity

from .. import formats
from . import interface

log = logging.getLogger(__name__)


class Trezor(interface.Device):
    """Connection to TREZOR device."""

    @classmethod
    def package_name(cls):
        """Python package name (at PyPI)."""
        return 'trezor-agent'

    required_version = '>=1.4.0'

    ui = None  # can be overridden by device's users
    _session = None  # cache one session per agent process

    @property
    def session(self):
        """Return cached session, or connect and pair if needed."""
        if self.__class__._session is None:
            assert self.ui is not None
            client = get_default_client(
                app_name="trezor-agent",
                pin_callback=self.ui.get_pin,
                code_entry_callback=self.ui.get_pairing_code,
            )
            if not client.features.unlocked:
                # Otherwise, some features are not available.
                client.ensure_unlocked()

            # If passphrase is enabled, allow entering it on the host.
            # If the entered passphrase is empty, enter it on the device (if supported).
            # Otherwise, open the default wallet with no passphrase.
            passphrase = PassphraseSetting.AUTO

            features = client.features
            if features.passphrase_protection:
                on_device = Capability.PassphraseEntry in features.capabilities
                if entered := self.ui.get_passphrase(on_device=on_device):
                    passphrase = entered

            session = client.get_session(passphrase=passphrase)
            log.info("%s @ fpr=%s", session, session.get_root_fingerprint().hex())
            self.__class__._session = session

        return self.__class__._session

    def connect(self):
        """One session is cached."""
        return self

    def close(self):
        """One session is cached."""
        pass

    def _sign_identity(self, identity, blob):
        """Call SignIdentity on the device; return the raw result."""
        curve_name = identity.get_curve_name(ecdh=False)
        try:
            return sign_identity(
                self.session,
                identity=self._identity_proto(identity),
                challenge_hidden=blob,
                challenge_visual='',
                ecdsa_curve_name=curve_name)
        except TrezorFailure as e:
            msg = '{} error: {}'.format(self, e)
            log.debug(msg, exc_info=True)
            raise interface.DeviceError(msg)

    def pubkey(self, identity, ecdh=False):
        """Return public key."""
        if identity.curve_name == formats.CURVE_MLDSA87_P384:
            # The device returns the complete SSH blob
            # (frame(name) || frame(ML-DSA-87 pk || frame(P-384 point))).
            if ecdh:
                raise interface.DeviceError(
                    'no ECDH for {}'.format(identity.curve_name))
            result = self._sign_identity(identity, b'')
            assert len(result.public_key) == 2717
            assert len(result.signature) == 0
            return bytes(result.public_key)
        if identity.curve_name in (formats.CURVE_NIST384,
                                   formats.CURVE_NIST521):
            # P-384/P-521 keys have no BIP32 path; the device derives
            # them from the seed and identity hash. Ask for the public
            # key via SignIdentity with an empty challenge.
            if ecdh:
                raise interface.DeviceError(
                    'no ECDH for {}'.format(identity.curve_name))
            log.debug('"%s" getting %s public key from %s',
                      identity.to_string(), identity.curve_name, self)
            result = self._sign_identity(identity, b'')
            log.debug('result: %s', result)
            assert len(result.public_key) in (97, 133)
            return formats.decompress_pubkey(
                pubkey=bytes(result.public_key),
                curve_name=identity.curve_name)
        curve_name = identity.get_curve_name(ecdh=ecdh)
        log.debug('"%s" getting public key (%s) from %s',
                  identity.to_string(), curve_name, self)
        addr = identity.get_bip32_address(ecdh=ecdh)
        result = get_public_node(
            self.session,
            n=addr,
            ecdsa_curve_name=curve_name)
        log.debug('result: %s', result)
        pubkey = bytes(result.node.public_key)
        return formats.decompress_pubkey(pubkey=pubkey, curve_name=identity.curve_name)

    def _identity_proto(self, identity):
        result = IdentityType()
        for name, value in identity.items():
            setattr(result, name, value)
        return result

    def sign(self, identity, blob):
        """Sign given blob and return the signature (as bytes)."""
        sig, _ = self.sign_with_pubkey(identity, blob)
        return sig

    def sign_with_pubkey(self, identity, blob):
        """Sign given blob and return the signature (as bytes)."""
        curve_name = identity.get_curve_name(ecdh=False)
        log.debug('"%s" signing %r (%s) on %s',
                  identity.to_string(), blob, curve_name, self)
        result = self._sign_identity(identity, blob)
        log.debug('result: %s', result)
        if identity.curve_name == formats.CURVE_MLDSA87_P384:
            # Complete SSH blobs, both components already encoded.
            assert len(result.public_key) == 2717
            assert 0 < len(result.signature) <= 4757
            return bytes(result.signature), bytes(result.public_key)
        if identity.curve_name in (formats.CURVE_NIST384,
                                   formats.CURVE_NIST521):
            # Raw r || s (48/66 bytes each); public key is uncompressed.
            assert len(result.signature) in (96, 132)
            assert len(result.public_key) in (97, 133)
            return bytes(result.signature), bytes(result.public_key)
        assert len(result.signature) == 65
        assert result.signature[:1] == b'\x00'
        return bytes(result.signature[1:]), bytes(result.public_key)

    def ecdh(self, identity, pubkey):
        """Get shared session key using Elliptic Curve Diffie-Hellman."""
        session_key, _ = self.ecdh_with_pubkey(identity, pubkey)
        return session_key

    def ecdh_with_pubkey(self, identity, pubkey):
        """Get shared session key using Elliptic Curve Diffie-Hellman & self public key."""
        curve_name = identity.get_curve_name(ecdh=True)
        log.debug('"%s" shared session key (%s) for %r from %s',
                  identity.to_string(), curve_name, pubkey, self)
        try:
            result = get_ecdh_session_key(
                self.session,
                identity=self._identity_proto(identity),
                peer_public_key=pubkey,
                ecdsa_curve_name=curve_name)
            log.debug('result: %s', result)
            assert len(result.session_key) in {65, 33}  # NIST256 or Curve25519
            assert result.session_key[:1] == b'\x04'
            self_pubkey = result.public_key
            if self_pubkey:
                self_pubkey = bytes(self_pubkey[1:])

            return bytes(result.session_key), self_pubkey
        except TrezorFailure as e:
            msg = '{} error: {}'.format(self, e)
            log.debug(msg, exc_info=True)
            raise interface.DeviceError(msg)
