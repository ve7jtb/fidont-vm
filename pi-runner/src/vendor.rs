//! Vendor command `0x40` for `tools/configure.py` provisioning (AAGUID, batch/enterprise/MTC certs).

use crate::env::PiEnv;
use core::convert::TryFrom;
use opensk::api::persist::{AAGUID_LENGTH, Attestation, AttestationId, Persist};
use opensk::ctap::data_formats::{
    extract_array, extract_byte_string, extract_integer, extract_map, extract_unsigned,
};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::ctap::{Channel, cbor_read, cbor_write};
use sk_cbor::{Value, cbor_map_options, destructure_cbor_map};

const VENDOR_COMMAND_CONFIGURE: u8 = 0x40;

pub fn process_vendor_command(env: &mut PiEnv, bytes: &[u8], channel: Channel) -> Option<Vec<u8>> {
    if bytes.is_empty() || bytes[0] != VENDOR_COMMAND_CONFIGURE {
        return None;
    }
    process_cbor(env, &bytes[1..], channel).unwrap_or_else(|e| Some(vec![e as u8]))
}

fn process_cbor(
    env: &mut PiEnv,
    cbor_bytes: &[u8],
    channel: Channel,
) -> CtapResult<Option<Vec<u8>>> {
    let decoded_cbor = cbor_read(cbor_bytes)?;
    let params = VendorConfigureParameters::try_from(decoded_cbor)?;
    let response = process_vendor_configure(env, params, channel)?;
    Ok(Some(encode_cbor(response.into())))
}

fn encode_cbor(value: Value) -> Vec<u8> {
    let mut response_vec = vec![Ctap2StatusCode::CTAP2_OK as u8];
    if cbor_write(value, &mut response_vec).is_err() {
        vec![Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR as u8]
    } else {
        response_vec
    }
}

#[derive(Debug, PartialEq, Eq)]
struct VendorConfigureParameters {
    aaguid: Option<[u8; AAGUID_LENGTH]>,
    attestation_material: Option<Attestation>,
    cert_append: Option<Vec<u8>>,
    attestation_id: Option<AttestationId>,
    disabled_credential_algorithms: Option<Vec<i64>>,
    disabled_preview_sign_algorithms: Option<Vec<i64>>,
    rsa_public_exponent: Option<u32>,
    rsa_modulus_mode: Option<u16>,
}

impl TryFrom<Value> for VendorConfigureParameters {
    type Error = Ctap2StatusCode;

    fn try_from(cbor_value: Value) -> CtapResult<Self> {
        destructure_cbor_map! {
            let {
                0x01 => aaguid,
                0x02 => attestation_material,
                0x03 => cert_append,
                0x04 => attestation_id,
                0x05 => disabled_credential_algorithms,
                0x06 => disabled_preview_sign_algorithms,
                0x07 => rsa_public_exponent,
                0x08 => rsa_modulus_mode,
            } = extract_map(cbor_value)?;
        }
        let aaguid = aaguid.map(extract_byte_string).transpose()?;
        let aaguid = aaguid
            .map(<[u8; AAGUID_LENGTH]>::try_from)
            .transpose()
            .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
        let attestation_material = attestation_material
            .map(Attestation::try_from)
            .transpose()?;
        let cert_append = cert_append.map(extract_byte_string).transpose()?;
        let attestation_id = match attestation_id {
            Some(val) => {
                let id_u64 = extract_unsigned(val)?;
                let id_u8 = u8::try_from(id_u64)
                    .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
                Some(
                    AttestationId::try_from(id_u8)
                        .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?,
                )
            }
            None => None,
        };
        let disabled_credential_algorithms = match disabled_credential_algorithms {
            Some(val) => {
                let arr = extract_array(val)?;
                let mut algs = Vec::with_capacity(arr.len());
                for item in arr {
                    algs.push(extract_integer(item)?);
                }
                Some(algs)
            }
            None => None,
        };
        let disabled_preview_sign_algorithms = match disabled_preview_sign_algorithms {
            Some(val) => {
                let arr = extract_array(val)?;
                let mut algs = Vec::with_capacity(arr.len());
                for item in arr {
                    algs.push(extract_integer(item)?);
                }
                Some(algs)
            }
            None => None,
        };
        let rsa_public_exponent = match rsa_public_exponent {
            Some(val) => {
                let exp = extract_unsigned(val)?;
                let exp_u32 = u32::try_from(exp)
                    .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
                if !matches!(exp_u32, 3 | 17 | 65537 | 65539 | 65540) {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                Some(exp_u32)
            }
            None => None,
        };
        let rsa_modulus_mode = match rsa_modulus_mode {
            Some(val) => {
                let m = extract_unsigned(val)?;
                let m_u16 = u16::try_from(m)
                    .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
                if !matches!(m_u16, 0 | 2048 | 3072 | 4096) {
                    return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
                }
                Some(m_u16)
            }
            None => None,
        };
        Ok(VendorConfigureParameters {
            aaguid,
            attestation_material,
            cert_append,
            attestation_id,
            disabled_credential_algorithms,
            disabled_preview_sign_algorithms,
            rsa_public_exponent,
            rsa_modulus_mode,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct VendorConfigureResponse {
    cert_programmed: bool,
    pkey_programmed: bool,
    aaguid_programmed: bool,
}

impl From<VendorConfigureResponse> for Value {
    fn from(vendor_response: VendorConfigureResponse) -> Self {
        let VendorConfigureResponse {
            cert_programmed,
            pkey_programmed,
            aaguid_programmed,
        } = vendor_response;

        cbor_map_options! {
            0x01 => cert_programmed,
            0x02 => pkey_programmed,
            0x03 => aaguid_programmed,
        }
    }
}

// OpenSK configure.py sends one 6000-byte prefix and one continuation.
// Keep the complete request in RAM so neither keys nor identity are published
// until the second approval and validation have both succeeded.
pub(crate) struct PendingProvision {
    params: VendorConfigureParameters,
    channel: Channel,
    started: std::time::Instant,
    session: u64,
}

fn needs_continuation(bytes: &[u8]) -> bool {
    if bytes.len() != 6000 {
        return false;
    }
    match bytes {
        [0x30, 0x82, hi, lo, ..] => usize::from(u16::from_be_bytes([*hi, *lo])) + 4 > bytes.len(),
        [0xa0..=0xbf, ..] => matches!(
            sk_cbor::reader::read_nested(bytes, Some(16)),
            Err(sk_cbor::reader::DecoderError::IncompleteCborData)
        ),
        _ => false,
    }
}

fn process_vendor_configure(
    env: &mut PiEnv,
    mut params: VendorConfigureParameters,
    channel: Channel,
) -> CtapResult<VendorConfigureResponse> {
    let invalid = Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER;
    let session = env.ccid_session();
    let pending = env.pending_provision.take();
    opensk::ctap::check_user_presence(env, channel)?;
    if channel == Channel::Ccid && session != env.ccid_session() {
        return Err(invalid);
    }
    // Older clients send an empty append as a no-op.
    if pending.is_none() && params.cert_append.as_deref() == Some(&[]) {
        params.cert_append = None;
    }
    if let Some(tail) = params.cert_append.take() {
        let first = pending.ok_or(invalid)?;
        if tail.is_empty()
            || first.channel != channel
            || (channel == Channel::Ccid && first.session != session)
            || first.started.elapsed().as_secs() >= 120
            || params.attestation_id.unwrap_or(AttestationId::Batch)
                != first.params.attestation_id.unwrap_or(AttestationId::Batch)
            || params.aaguid.is_some()
            || params.attestation_material.is_some()
            || params.disabled_credential_algorithms.is_some()
            || params.disabled_preview_sign_algorithms.is_some()
            || params.rsa_public_exponent.is_some()
            || params.rsa_modulus_mode.is_some()
        {
            return Err(invalid);
        }
        params = first.params;
        let material = params.attestation_material.as_mut().ok_or(invalid)?;
        material.certificate.extend_from_slice(&tail);
    } else if params
        .attestation_material
        .as_ref()
        .is_some_and(|m| needs_continuation(&m.certificate))
    {
        env.pending_provision = Some(PendingProvision {
            params,
            channel,
            started: std::time::Instant::now(),
            session,
        });
        return Ok(VendorConfigureResponse {
            cert_programmed: false,
            pkey_programmed: false,
            aaguid_programmed: false,
        });
    }

    env.edit_image(|image| {
        let attestation_id = params.attestation_id.unwrap_or(AttestationId::Batch);
        let existing_attestation = image.get_attestation(attestation_id)?;
        let has_existing_attestation = existing_attestation.is_some();
        let has_existing_aaguid = image.find(opensk::api::persist::keys::AAGUID)?.is_some();

        let mut response = VendorConfigureResponse {
            cert_programmed: has_existing_attestation,
            pkey_programmed: has_existing_attestation,
            aaguid_programmed: has_existing_aaguid,
        };

        let replacing = params.attestation_material.is_some();
        let effective_guid = params.aaguid.unwrap_or(image.aaguid()?);
        if let Some(data) = params.attestation_material {
            if attestation_id == AttestationId::Enterprise {
                // Enterprise material may be a raw certificate or an MTC descriptor.
                if data.certificate.first() == Some(&0x30) {
                    crate::attestation::validate_packed_identity(
                        &data.wrapped_private_key,
                        &data.certificate,
                        &effective_guid,
                    )
                    .map_err(|_| invalid)?;
                } else if opensk::ctap::mtc::ProvisionedMtcAttestation::from_bytes(
                    &data.certificate,
                )
                .is_none()
                {
                    return Err(invalid);
                }
            }
            if has_existing_attestation {
                image.set_attestation(attestation_id, None)?;
            }
            image.set_attestation(attestation_id, Some(&data))?;
            if attestation_id == AttestationId::Enterprise {
                image.insert(opensk::api::persist::keys::ENTERPRISE_ATTESTATION, &[])?;
            }
            response.cert_programmed = true;
            response.pkey_programmed = true;
        }

        let changed_guid = image.aaguid()? != effective_guid;
        if changed_guid {
            // A retained MTC proof includes the AAGUID. It cannot be reused for
            // a new identity. Check the other role before committing either.
            for role in [AttestationId::Batch, AttestationId::Enterprise] {
                if replacing && attestation_id == role {
                    continue;
                }
                if let Some(att) = image.get_attestation(role)? {
                    if opensk::ctap::mtc::ProvisionedMtcAttestation::from_bytes(
                        &att.certificate,
                    ).is_some() {
                        return Err(invalid);
                    }
                    crate::attestation::checked_packed_leaf(&att, &effective_guid)
                        .map_err(|_| invalid)?;
                }
            }
        }
        if changed_guid || (replacing && attestation_id == AttestationId::Batch) {
            let current = image.get_attestation(AttestationId::Batch)?;
            if let Some(batch) = current.as_ref() {
                crate::attestation::checked_packed_leaf(batch, &effective_guid)
                    .map_err(|_| invalid)?;
            }
            if changed_guid || current != existing_attestation {
                crate::attestation::clear_profile(image)?;
            }
        }
        if let Some(guid) = params.aaguid {
            image.set_aaguid(&guid)?;
            response.aaguid_programmed = true;
        }

        if let Some(algs) = params.disabled_credential_algorithms {
            let algs = crate::env::normalize_disabled(algs, false)
                .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
            crate::env::validate_credentials(&algs)?;
            image.set_disabled_credential_algorithms(&algs)?;
        }
        if let Some(algs) = params.disabled_preview_sign_algorithms {
            let algs = crate::env::normalize_disabled(algs, true)
                .map_err(|_| Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
            image.set_disabled_preview_sign_algorithms(&algs)?;
        }
        if let Some(exp) = params.rsa_public_exponent {
            image.set_rsa_public_exponent(exp)?;
        }
        if let Some(mode) = params.rsa_modulus_mode {
            image.set_rsa_modulus_mode(mode)?;
        }
        Ok(response)
    })
}
