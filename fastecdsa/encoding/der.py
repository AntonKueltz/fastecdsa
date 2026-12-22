from . import SigEncoder
from .asn1 import (
    ASN1EncodingError,
    INTEGER,
    SEQUENCE,
    asn1_structure,
    parse_asn1_int,
    parse_asn1_length,
)
from .util import bytes_to_int, int_to_bytes


class InvalidDerSignature(Exception):
    pass


class DEREncoder(SigEncoder):
    @staticmethod
    def encode_signature(r: int, s: int) -> bytes:
        """Encode an EC signature in serialized DER format as described in
           https://tools.ietf.org/html/rfc2459 (section 7.2.2) and as detailed by
           bip-0066

        Args:
            r, s

        Returns:
            bytes: The DER encoded signature

        """
        r_bytes = int_to_bytes(r)
        if r_bytes[0] & 0x80:
            r_bytes = b"\x00" + r_bytes
        s_bytes = int_to_bytes(s)
        if s_bytes[0] & 0x80:
            s_bytes = b"\x00" + s_bytes

        r_asn1 = asn1_structure(INTEGER, r_bytes)
        s_asn1 = asn1_structure(INTEGER, s_bytes)
        return asn1_structure(SEQUENCE, r_asn1 + s_asn1)

    @staticmethod
    def decode_signature(binary_data: bytes) -> tuple[int, int]:
        """Decode an EC signature from serialized DER format as described in
        https://tools.ietf.org/html/rfc2459 (section 7.2.2) and as detailed by
        bip-0066

        Args:
            binary_data (bytes): A sequence of bytes respresenting an ECDSA signature.

        Returns (r,s)
        """

        def _validate_int_bytes(data: bytes) -> None:
            if not data:
                raise InvalidDerSignature("Signature contains an empty value")

            # check for negative values, indicated by leading 1 bit
            if data[0] & 0x80:
                raise InvalidDerSignature("Signature contains a negative value")

            # check for leading 0x00s that aren't there to disambiguate possible negative values
            if data[0] == 0x00 and len(data) > 1 and not data[1] & 0x80:
                raise InvalidDerSignature("Invalid leading 0x00 byte in ASN.1 integer")

        # overarching structure must be a sequence
        if not binary_data or binary_data[0] != ord(SEQUENCE):
            raise InvalidDerSignature("First byte should be ASN.1 SEQUENCE")

        try:
            seqlen, sequence, leftover = parse_asn1_length(binary_data[1:], strict=True)
        except ASN1EncodingError as asn1_error:
            raise InvalidDerSignature(asn1_error)

        # sequence should be entirety remaining data
        if leftover:
            raise InvalidDerSignature(
                f"Expected a sequence of {seqlen} bytes, got {len(sequence + leftover)}"
            )

        try:
            _, r, sdata = parse_asn1_int(sequence, strict=True)
            _, s, leftover = parse_asn1_int(sdata, strict=True)
        except ASN1EncodingError as asn1_error:
            raise InvalidDerSignature(asn1_error)

        if leftover:
            raise InvalidDerSignature(f"Leftover bytes remain after parsing r and s")

        _validate_int_bytes(r)
        _validate_int_bytes(s)
        return bytes_to_int(r), bytes_to_int(s)
