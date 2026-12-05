//// Elliptic Curve Cryptography key generation and management.
////
//// Key pair generation and management for elliptic curve cryptography,
//// supporting standard NIST curves and secp256k1. EC keys can be used for
//// both ECDSA signatures and ECDH key agreement.
////
//// ## Key Generation
////
//// ```gleam
//// import kryptos/ec
////
//// let #(private_key, public_key) = ec.generate_key_pair(ec.P256)
//// ```
////
//// ## Import/Export
////
//// ```gleam
//// import kryptos/ec
////
//// let #(private_key, _public_key) = ec.generate_key_pair(ec.P256)
//// let assert Ok(pem) = ec.to_pem(private_key)
//// let assert Ok(#(imported_private, _)) = ec.from_pem(pem)
//// ```

import gleam/bit_array
import gleam/bool
import gleam/result
import kryptos/internal/der
import kryptos/internal/utils

/// An elliptic curve private key.
pub type PrivateKey

/// An elliptic curve public key.
pub type PublicKey

/// Supported elliptic curves for key generation.
pub type Curve {
  /// NIST P-256 curve (secp256r1, prime256v1). 256-bit key size.
  ///
  /// **Security note:** 256-bit elliptic curves are no longer considered
  /// secure for new applications. Prefer `kryptos/mldsa` (for signatures),
  /// `P384`, or `P521`.
  P256
  /// NIST P-384 curve (secp384r1). 384-bit key size.
  P384
  /// NIST P-521 curve (secp521r1). 521-bit key size.
  P521
  /// Koblitz curve used by Bitcoin and Ethereum. 256-bit key size.
  ///
  /// **Security note:** 256-bit elliptic curves are no longer considered
  /// secure for new applications. Prefer `kryptos/mldsa` (for signatures),
  /// `P384`, or `P521`.
  Secp256k1
}

/// Returns the coordinate size in bytes for the given curve.
pub fn coordinate_size(curve: Curve) -> Int {
  case curve {
    P256 | Secp256k1 -> 32
    P384 -> 48
    P521 -> 66
  }
}

/// Generates a new elliptic curve key pair.
@external(erlang, "kryptos_ffi", "ec_generate_key_pair")
@external(javascript, "../kryptos_ffi.mjs", "ecGenerateKeyPair")
pub fn generate_key_pair(curve: Curve) -> #(PrivateKey, PublicKey)

/// Imports an EC private key from PEM-encoded data.
///
/// The key must be in PKCS#8 format.
@external(erlang, "kryptos_ffi", "ec_import_private_key_pem")
@external(javascript, "../kryptos_ffi.mjs", "ecImportPrivateKeyPem")
pub fn from_pem(pem: String) -> Result(#(PrivateKey, PublicKey), Nil)

/// Imports an EC private key from DER-encoded data.
///
/// The key must be in PKCS#8 format.
@external(erlang, "kryptos_ffi", "ec_import_private_key_der")
@external(javascript, "../kryptos_ffi.mjs", "ecImportPrivateKeyDer")
pub fn from_der(der: BitArray) -> Result(#(PrivateKey, PublicKey), Nil)

/// Exports an EC private key to PEM format.
///
/// The key is exported in PKCS#8 format.
pub fn to_pem(key: PrivateKey) -> Result(String, Nil) {
  do_to_pem(key) |> utils.normalize_pem
}

@external(erlang, "kryptos_ffi", "ec_export_private_key_pem")
@external(javascript, "../kryptos_ffi.mjs", "exportPrivateKeyPem")
fn do_to_pem(key: PrivateKey) -> Result(String, Nil)

/// Exports an EC private key to DER format.
///
/// The key is exported in PKCS#8 format.
@external(erlang, "kryptos_ffi", "ec_export_private_key_der")
@external(javascript, "../kryptos_ffi.mjs", "exportPrivateKeyDer")
pub fn to_der(key: PrivateKey) -> Result(BitArray, Nil)

/// Imports an EC public key from PEM-encoded data.
///
/// The key must be in SPKI format.
pub fn public_key_from_pem(pem: String) -> Result(PublicKey, Nil) {
  utils.pem_to_der(pem)
  |> result.try(public_key_from_der)
}

/// Imports an EC public key from DER-encoded data.
///
/// The key must be in SPKI format and use a named curve.
pub fn public_key_from_der(der_bytes: BitArray) -> Result(PublicKey, Nil) {
  use <- bool.guard(when: !is_named_curve(der_bytes), return: Error(Nil))
  do_public_key_from_der(der_bytes)
}

@external(erlang, "kryptos_ffi", "ec_import_public_key_der")
@external(javascript, "../kryptos_ffi.mjs", "ecImportPublicKeyDer")
fn do_public_key_from_der(der_bytes: BitArray) -> Result(PublicKey, Nil)

fn is_named_curve(spki: BitArray) -> Bool {
  let parsed = {
    use #(spki_content, _) <- result.try(der.parse_sequence(spki))
    use #(alg_id, _) <- result.try(der.parse_sequence(spki_content))
    use #(_alg_oid, params) <- result.try(der.parse_oid(alg_id))
    der.parse_oid(params)
  }
  result.is_ok(parsed)
}

/// Imports an EC public key from a compressed or uncompressed SEC1 point.
///
/// A compressed point must be encoded as `0x02 || x` or `0x03 || x`.
/// An uncompressed point must be encoded as `0x04 || x || y`. Coordinates
/// must be padded to the curve's coordinate size.
///
/// Imported points are validated on the selected curve. Malformed encodings,
/// unsupported point formats, and points not on the curve return `Error(Nil)`.
///
/// ## Example
///
/// ```gleam
/// import kryptos/ec
///
/// let #(_private_key, public_key) = ec.generate_key_pair(ec.P256)
/// let point = ec.public_key_to_raw_point(public_key)
/// let assert Ok(imported) = ec.public_key_from_raw_point(ec.P256, point)
/// ```
@external(erlang, "kryptos_ffi", "ec_public_key_from_raw_point")
@external(javascript, "../kryptos_ffi.mjs", "ecPublicKeyFromRawPoint")
pub fn public_key_from_raw_point(
  curve: Curve,
  point: BitArray,
) -> Result(PublicKey, Nil)

/// Exports a public key to uncompressed SEC1 point format.
///
/// Returns a BitArray in the format: `0x04 || X || Y` where X and Y are
/// the coordinates of the public key point, each padded to the curve's
/// coordinate size.
///
/// If the key was imported with a compressed point format, it will be
/// automatically decompressed.
///
/// Importing a point exported by this function returns the same public key.
@external(erlang, "kryptos_ffi", "ec_public_key_to_raw_point")
@external(javascript, "../kryptos_ffi.mjs", "ecPublicKeyToRawPoint")
pub fn public_key_to_raw_point(key: PublicKey) -> BitArray

/// Exports an EC public key to PEM format.
///
/// The key is exported in SPKI format.
pub fn public_key_to_pem(key: PublicKey) -> Result(String, Nil) {
  do_public_key_to_pem(key) |> utils.normalize_pem
}

@external(erlang, "kryptos_ffi", "ec_export_public_key_pem")
@external(javascript, "../kryptos_ffi.mjs", "exportPublicKeyPem")
fn do_public_key_to_pem(key: PublicKey) -> Result(String, Nil)

/// Exports an EC public key to DER format.
///
/// The key is exported in SPKI format.
@external(erlang, "kryptos_ffi", "ec_export_public_key_der")
@external(javascript, "../kryptos_ffi.mjs", "exportPublicKeyDer")
pub fn public_key_to_der(key: PublicKey) -> Result(BitArray, Nil)

/// Derives the public key from an EC private key.
@external(erlang, "kryptos_ffi", "ec_public_key_from_private")
@external(javascript, "../kryptos_ffi.mjs", "ecPublicKeyFromPrivate")
pub fn public_key_from_private_key(key: PrivateKey) -> PublicKey

/// Returns the curve for an EC private key.
@external(erlang, "kryptos_ffi", "ec_private_key_curve")
@external(javascript, "../kryptos_ffi.mjs", "ecPrivateKeyCurve")
pub fn curve(key: PrivateKey) -> Curve

/// Returns the curve for an EC public key.
@external(erlang, "kryptos_ffi", "ec_public_key_curve")
@external(javascript, "../kryptos_ffi.mjs", "ecPublicKeyCurve")
pub fn public_key_curve(key: PublicKey) -> Curve

/// Exports an EC private key to raw scalar bytes.
///
/// Returns the private scalar (the "d" value in JWK terminology) as
/// big-endian bytes. The size matches the curve's coordinate size.
///
/// ## Example
///
/// ```gleam
/// import kryptos/ec
///
/// let #(private_key, _public_key) = ec.generate_key_pair(ec.P256)
/// let scalar = ec.to_bytes(private_key)
/// ```
@external(erlang, "kryptos_ffi", "ec_private_key_to_bytes")
@external(javascript, "../kryptos_ffi.mjs", "ecPrivateKeyToBytes")
pub fn to_bytes(key: PrivateKey) -> BitArray

/// Imports an EC private key from raw scalar bytes.
///
/// The scalar should be in big-endian format with size matching the
/// curve's coordinate size (32 bytes for P256/Secp256k1, 48 for P384,
/// 66 for P521).
///
/// ## Example
///
/// ```gleam
/// import kryptos/ec
///
/// let #(private_key, _public_key) = ec.generate_key_pair(ec.P256)
/// let scalar = ec.to_bytes(private_key)
/// let assert Ok(#(imported, _pub)) = ec.from_bytes(ec.P256, scalar)
/// ```
pub fn from_bytes(
  curve: Curve,
  private_bytes: BitArray,
) -> Result(#(PrivateKey, PublicKey), Nil) {
  case normalize_scalar(private_bytes, coordinate_size(curve)) {
    Ok(scalar) -> do_from_bytes(curve, scalar)
    Error(Nil) -> Error(Nil)
  }
}

@external(erlang, "kryptos_ffi", "ec_private_key_from_bytes")
@external(javascript, "../kryptos_ffi.mjs", "ecPrivateKeyFromBytes")
fn do_from_bytes(
  curve: Curve,
  scalar: BitArray,
) -> Result(#(PrivateKey, PublicKey), Nil)

fn normalize_scalar(scalar: BitArray, size: Int) -> Result(BitArray, Nil) {
  let actual_size = bit_array.byte_size(scalar)
  use <- bool.guard(when: actual_size == 0, return: Error(Nil))
  case scalar {
    _ if actual_size == size -> Ok(scalar)
    <<0, rest:bytes-size(size)>> -> Ok(rest)
    _ if actual_size < size -> Ok(utils.pad_left(scalar, size))
    _ -> Error(Nil)
  }
}
