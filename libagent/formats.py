"""SSH format parsing and formatting tools."""
import base64
import hashlib
import io
import logging

import nacl.signing
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import \
    encode_dss_signature

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 46 has no ML-DSA support
    mldsa = None

from . import util

log = logging.getLogger(__name__)

# Supported ECDSA curves (for SSH and GPG)
CURVE_NIST256 = 'nist256p1'
CURVE_NIST384 = 'nistp384'
CURVE_NIST521 = 'nistp521'
CURVE_ED25519 = 'ed25519'
CURVE_MLDSA87_P384 = 'mldsa87-p384'
SUPPORTED_CURVES = {CURVE_NIST256, CURVE_NIST384, CURVE_NIST521, CURVE_ED25519,
                    CURVE_MLDSA87_P384}

# Supported ECDH curves (for GPG)
ECDH_NIST256 = 'nist256p1'
ECDH_CURVE25519 = 'curve25519'

# SSH key types
SSH_CERT_POSTFIX = b'-cert-v01@openssh.com'
SSH_NIST256_DER_OCTET = b'\x04'
SSH_NIST256_KEY_PREFIX = b'ecdsa-sha2-'
SSH_NIST256_CURVE_NAME = b'nistp256'
SSH_NIST256_KEY_TYPE = SSH_NIST256_KEY_PREFIX + SSH_NIST256_CURVE_NAME
SSH_NIST256_CERT_TYPE = SSH_NIST256_KEY_TYPE + SSH_CERT_POSTFIX
SSH_NIST384_CURVE_NAME = b'nistp384'
SSH_NIST384_KEY_TYPE = SSH_NIST256_KEY_PREFIX + SSH_NIST384_CURVE_NAME
SSH_NIST384_CERT_TYPE = SSH_NIST384_KEY_TYPE + SSH_CERT_POSTFIX
SSH_NIST521_CURVE_NAME = b'nistp521'
SSH_NIST521_KEY_TYPE = SSH_NIST256_KEY_PREFIX + SSH_NIST521_CURVE_NAME
SSH_NIST521_CERT_TYPE = SSH_NIST521_KEY_TYPE + SSH_CERT_POSTFIX
SSH_ED25519_KEY_TYPE = b'ssh-ed25519'
SSH_ED25519_CERT_TYPE = SSH_ED25519_KEY_TYPE + SSH_CERT_POSTFIX
# ML-DSA-87 + P-384 composite (draft-ietf-sshm-composite-sigs-01).
SSH_MLDSA87_P384_KEY_TYPE = b'ssh-mldsa87-p384'
MLDSA87_PUBLIC_KEY_SIZE = 2592
MLDSA87_SIGNATURE_SIZE = 4627
MLDSA87_P384_HYBRID_LABEL = b'COMPSIG-MLDSA87-ECDSA-P384-SHA512'
MLDSA87_P384_HYBRID_PREFIX = b'CompositeAlgorithmSignatures2025'
SUPPORTED_KEY_TYPES = {SSH_NIST256_KEY_TYPE, SSH_NIST256_CERT_TYPE,
                       SSH_NIST384_KEY_TYPE, SSH_NIST384_CERT_TYPE,
                       SSH_NIST521_KEY_TYPE, SSH_NIST521_CERT_TYPE,
                       SSH_ED25519_KEY_TYPE, SSH_ED25519_CERT_TYPE,
                       SSH_MLDSA87_P384_KEY_TYPE}

# Map SSH key type to (curve class, curve name, hash algorithm).
_NIST_CURVES = {
    SSH_NIST256_KEY_TYPE: (ec.SECP256R1, CURVE_NIST256, hashes.SHA256),
    SSH_NIST256_CERT_TYPE: (ec.SECP256R1, CURVE_NIST256, hashes.SHA256),
    SSH_NIST384_KEY_TYPE: (ec.SECP384R1, CURVE_NIST384, hashes.SHA384),
    SSH_NIST384_CERT_TYPE: (ec.SECP384R1, CURVE_NIST384, hashes.SHA384),
    SSH_NIST521_KEY_TYPE: (ec.SECP521R1, CURVE_NIST521, hashes.SHA512),
    SSH_NIST521_CERT_TYPE: (ec.SECP521R1, CURVE_NIST521, hashes.SHA512),
}


def fingerprint(blob):
    """
    Compute SSH fingerprint for specified blob.

    See https://en.wikipedia.org/wiki/Public_key_fingerprint for details.
    """
    digest = hashlib.md5(blob).digest()
    return ':'.join('{:02x}'.format(c) for c in bytearray(digest))


def __skip_certificate_fields(s):
    _serial_number = util.recv(s, '>Q')
    _type = util.recv(s, '>L')
    _key_id = util.read_frame(s)
    _valid_principals = util.read_frame(s)
    _valid_after = util.recv(s, '>Q')
    _valid_before = util.recv(s, '>Q')
    _critical_options = util.read_frame(s)
    _extensions = util.read_frame(s)
    _reserved = util.read_frame(s)
    _signature_key = util.read_frame(s)
    _signature = util.read_frame(s)


def parse_pubkey(blob):
    """
    Parse SSH public key from given blob.

    Construct a verifier for ECDSA signatures.
    The verifier returns the signatures in the required SSH format.
    Currently, NIST256P1 and ED25519 elliptic curves are supported.
    """
    # pylint: disable=too-many-locals
    fp = fingerprint(blob)
    s = io.BytesIO(blob)
    key_type = util.read_frame(s)
    log.debug('key type: %s', key_type)
    assert key_type in SUPPORTED_KEY_TYPES, key_type

    result = {'blob': blob, 'type': key_type, 'fingerprint': fp}

    if key_type in _NIST_CURVES:
        curve_class, curve_name_str, hash_alg = _NIST_CURVES[key_type]
        if key_type in (SSH_NIST256_CERT_TYPE, SSH_NIST384_CERT_TYPE,
                        SSH_NIST521_CERT_TYPE):
            _nonce = util.read_frame(s)

        curve_name = util.read_frame(s)
        log.debug('curve name: %s', curve_name)
        point = util.read_frame(s)

        if key_type in (SSH_NIST256_CERT_TYPE, SSH_NIST384_CERT_TYPE,
                        SSH_NIST521_CERT_TYPE):
            __skip_certificate_fields(s)
        assert s.read() == b''
        _type, point = point[:1], point[1:]
        assert _type == SSH_NIST256_DER_OCTET
        size = len(point) // 2
        assert len(point) == 2 * size
        coords = (util.bytes2num(point[:size]), util.bytes2num(point[size:]))

        public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            curve_class(), SSH_NIST256_DER_OCTET + point)

        def ecdsa_verifier(sig, msg, _pk=public_key, _size=size,
                           _hash=hash_alg):
            assert len(sig) == 2 * _size
            r = util.bytes2num(sig[:_size])
            s = util.bytes2num(sig[_size:])
            signature = encode_dss_signature(r, s)
            _pk.verify(signature, msg, ec.ECDSA(_hash()))
            parts = [sig[:_size], sig[_size:]]
            return b''.join([util.frame(b'\x00' + p) for p in parts])

        result.update(point=coords, curve=curve_name_str,
                      verifier=ecdsa_verifier)

    if key_type in (SSH_ED25519_KEY_TYPE, SSH_ED25519_CERT_TYPE):
        if key_type == SSH_ED25519_CERT_TYPE:
            _nonce = util.read_frame(s)
        pubkey = util.read_frame(s)
        if key_type == SSH_ED25519_CERT_TYPE:
            __skip_certificate_fields(s)
        assert s.read() == b''

        def ed25519_verify(sig, msg):
            assert len(sig) == 64
            vk = nacl.signing.VerifyKey(bytes(pubkey),
                                        encoder=nacl.encoding.RawEncoder)
            vk.verify(msg, sig)
            log.debug('verify signature')
            return sig

        result.update(curve=CURVE_ED25519, verifier=ed25519_verify)

    if key_type == SSH_MLDSA87_P384_KEY_TYPE:
        if mldsa is None:
            raise ValueError('ML-DSA-87 support requires cryptography >= 46')
        # frame(name) || frame(ML-DSA-87 public key || frame(P-384 point))
        inner = util.read_frame(s)
        assert s.read() == b''
        assert len(inner) > MLDSA87_PUBLIC_KEY_SIZE + 4
        ml_pk = inner[:MLDSA87_PUBLIC_KEY_SIZE]
        point_stream = io.BytesIO(inner[MLDSA87_PUBLIC_KEY_SIZE:])
        point = util.read_frame(point_stream)
        assert not point_stream.read()
        assert len(point) == 97 and point[:1] == b'\x04'
        ml_public_key = mldsa.MLDSA87PublicKey.from_public_bytes(ml_pk)
        ecdsa_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(), point)

        def hybrid_verifier(sig, msg, _ml_pk=ml_public_key,
                            _ecdsa_pk=ecdsa_public_key):
            # Device returns frame(name) || frame(ML signature ||
            # mpint r || mpint s). Return the inner part; the SSH agent
            # response wraps it in a frame with the key type.
            sig_stream = io.BytesIO(sig)
            assert util.read_frame(sig_stream) == SSH_MLDSA87_P384_KEY_TYPE
            raw = util.read_frame(sig_stream)
            assert not sig_stream.read()
            assert len(raw) > MLDSA87_SIGNATURE_SIZE + 8
            ml_sig, rest = raw[:MLDSA87_SIGNATURE_SIZE], raw[MLDSA87_SIGNATURE_SIZE:]
            r_stream = io.BytesIO(rest)
            r_bytes = util.read_frame(r_stream)
            s_bytes = util.read_frame(r_stream)
            assert not r_stream.read()
            representative = (
                MLDSA87_P384_HYBRID_PREFIX + MLDSA87_P384_HYBRID_LABEL +
                b'\x00' + hashlib.sha512(msg).digest())
            _ml_pk.verify(ml_sig, representative, MLDSA87_P384_HYBRID_LABEL)
            _ecdsa_pk.verify(
                encode_dss_signature(util.bytes2num(r_bytes),
                                     util.bytes2num(s_bytes)),
                representative, ec.ECDSA(hashes.SHA384()))
            return raw

        result.update(curve=CURVE_MLDSA87_P384, verifier=hybrid_verifier)

    return result


def _decompress_ed25519(pubkey):
    """Load public key from the serialized blob (stripping the prefix byte)."""
    if pubkey[:1] in {b'\x00', b'\x01'}:
        # set by Trezor fsm_msgSignIdentity() and fsm_msgGetPublicKey()
        return nacl.signing.VerifyKey(pubkey[1:], encoder=nacl.encoding.RawEncoder)
    else:
        return None


def _decompress_nist256(pubkey):
    """
    Load public key from the serialized blob.

    Cryptography validates and decompresses the SEC1-encoded point.
    """
    if pubkey[:1] in {b'\x02', b'\x03'}:  # set by ecdsa_get_public_key33()
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pubkey)
        except ValueError:
            return None
    else:
        return None


def _decompress_nist384(pubkey):
    """Load an uncompressed P-384 public key (0x04 || x || y, 97 bytes)."""
    if len(pubkey) == 97 and pubkey[:1] == b'\x04':
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP384R1(), pubkey)
        except ValueError:
            return None
    return None


def _decompress_nist521(pubkey):
    """Load an uncompressed P-521 public key (0x04 || x || y, 133 bytes)."""
    if len(pubkey) == 133 and pubkey[:1] == b'\x04':
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP521R1(), pubkey)
        except ValueError:
            return None
    return None


def decompress_pubkey(pubkey, curve_name):
    """
    Load public key from the serialized blob.

    Raise ValueError on parsing error.
    """
    vk = None
    if len(pubkey) == 97 and curve_name == CURVE_NIST384:
        vk = _decompress_nist384(pubkey)
    elif len(pubkey) == 133 and curve_name == CURVE_NIST521:
        vk = _decompress_nist521(pubkey)
    elif len(pubkey) == 33:
        decompress = {
            CURVE_NIST256: _decompress_nist256,
            CURVE_ED25519: _decompress_ed25519,
            ECDH_CURVE25519: _decompress_ed25519,
        }[curve_name]
        vk = decompress(pubkey)

    if not vk:
        msg = 'invalid {!s} public key: {!r}'.format(curve_name, pubkey)
        raise ValueError(msg)

    return vk


def serialize_verifying_key(vk):
    """
    Serialize a public key into SSH format (for exporting to text format).

    Currently, NIST256P1 and ED25519 elliptic curves are supported.
    Raise TypeError on unsupported key format.
    """
    if isinstance(vk, nacl.signing.VerifyKey):
        pubkey = vk.encode(encoder=nacl.encoding.RawEncoder)
        key_type = SSH_ED25519_KEY_TYPE
        blob = util.frame(SSH_ED25519_KEY_TYPE) + util.frame(pubkey)
        return key_type, blob

    if (isinstance(vk, ec.EllipticCurvePublicKey) and
            isinstance(vk.curve, ec.SECP256R1)):
        curve_name = SSH_NIST256_CURVE_NAME
        key_blob = vk.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        parts = [SSH_NIST256_KEY_TYPE, curve_name, key_blob]
        key_type = SSH_NIST256_KEY_TYPE
        blob = b''.join([util.frame(p) for p in parts])
        return key_type, blob

    if (isinstance(vk, ec.EllipticCurvePublicKey) and
            isinstance(vk.curve, ec.SECP384R1)):
        curve_name = SSH_NIST384_CURVE_NAME
        key_blob = vk.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        parts = [SSH_NIST384_KEY_TYPE, curve_name, key_blob]
        key_type = SSH_NIST384_KEY_TYPE
        blob = b''.join([util.frame(p) for p in parts])
        return key_type, blob

    if (isinstance(vk, ec.EllipticCurvePublicKey) and
            isinstance(vk.curve, ec.SECP521R1)):
        curve_name = SSH_NIST521_CURVE_NAME
        key_blob = vk.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        parts = [SSH_NIST521_KEY_TYPE, curve_name, key_blob]
        key_type = SSH_NIST521_KEY_TYPE
        blob = b''.join([util.frame(p) for p in parts])
        return key_type, blob

    raise TypeError('unsupported {!r}'.format(vk))


def export_public_key(vk, label):
    """
    Export public key to text format.

    The resulting string can be written into a .pub file or
    appended to the ~/.ssh/authorized_keys file.
    """
    key_type, blob = serialize_verifying_key(vk)
    log.debug('fingerprint: %s', fingerprint(blob))
    b64 = base64.b64encode(blob).decode('ascii')
    return '{} {} {}\n'.format(key_type.decode('ascii'), b64, label)


def export_hybrid_public_key(blob, label):
    """Export an ML-DSA-87/P-384 SSH blob (already in SSH format)."""
    b64 = base64.b64encode(blob).decode('ascii')
    return '{} {} {}\n'.format(SSH_MLDSA87_P384_KEY_TYPE.decode('ascii'),
                               b64, label)


def import_public_key(line):
    """Parse public key textual format, as saved at a .pub file."""
    log.debug('loading SSH public key: %r', line)
    file_type, base64blob, name = line.strip().split(maxsplit=2)
    blob = base64.b64decode(base64blob)
    result = parse_pubkey(blob)
    result['name'] = name.encode('utf-8')
    assert result['type'] == file_type.encode('ascii')
    log.debug('loaded %s public key: %s', file_type, result['fingerprint'])
    return result


def get_ecdh_curve_name(signature_curve_name):
    """Return appropriate curve for ECDH for specified signing curve."""
    if signature_curve_name in (CURVE_NIST384, CURVE_NIST521,
                                CURVE_MLDSA87_P384):
        raise ValueError('no ECDH curve for {}'.format(signature_curve_name))
    return {
        CURVE_NIST256: ECDH_NIST256,
        CURVE_ED25519: ECDH_CURVE25519,
        ECDH_CURVE25519: ECDH_CURVE25519,
    }[signature_curve_name]
