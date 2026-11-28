//! Vendor command `0x40` for `tools/configure.py` provisioning (AAGUID, batch/enterprise/MTC certs).

use crate::env::PiEnv;
use core::convert::TryFrom;
use opensk::api::persist::{AAGUID_LENGTH, Attestation, AttestationId, Persist};
use opensk::ctap::data_formats::{extract_byte_string, extract_map, extract_unsigned};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::ctap::{cbor_read, cbor_write, Channel};
use opensk::env::Env;
use sk_cbor::{cbor_map_options, destructure_cbor_map, Value};

const VENDOR_COMMAND_CONFIGURE: u8 = 0x40;

pub fn process_vendor_command(
    env: &mut PiEnv,
    bytes: &[u8],
    channel: Channel,
) -> Option<Vec<u8>> {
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
        Ok(VendorConfigureParameters {
            aaguid,
            attestation_material,
            cert_append,
            attestation_id,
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

fn process_vendor_configure(
    env: &mut PiEnv,
    params: VendorConfigureParameters,
    channel: Channel,
) -> CtapResult<VendorConfigureResponse> {
    opensk::ctap::check_user_presence(env, channel)?;

    let attestation_id = params.attestation_id.unwrap_or(AttestationId::Batch);
    let existing_attestation = env.persist().get_attestation(attestation_id)?;
    let has_existing_attestation = existing_attestation.is_some();
    let has_existing_aaguid = env
        .persist()
        .find(opensk::api::persist::keys::AAGUID)?
        .is_some();

    let mut response = VendorConfigureResponse {
        cert_programmed: has_existing_attestation,
        pkey_programmed: has_existing_attestation,
        aaguid_programmed: has_existing_aaguid,
    };

    if let Some(data) = params.attestation_material {
        if has_existing_attestation {
            env.persist().set_attestation(attestation_id, None)?;
        }
        env.persist().set_attestation(attestation_id, Some(&data))?;
        if attestation_id == AttestationId::Enterprise {
            env.persist()
                .insert(opensk::api::persist::keys::ENTERPRISE_ATTESTATION, &[])?;
        }
        response.cert_programmed = true;
        response.pkey_programmed = true;
    }

    if let Some(extra_cert_bytes) = params.cert_append {
        let mut current = env
            .persist()
            .read_attestation_certificate_for_id(attestation_id)?
            .ok_or(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
        current.extend_from_slice(&extra_cert_bytes);
        env.persist()
            .write_attestation_certificate_for_id(attestation_id, Some(&current))?;
        response.cert_programmed = true;
    }

    if let Some(aaguid_bytes) = params.aaguid {
        env.persist().set_aaguid(&aaguid_bytes)?;
        response.aaguid_programmed = true;
    }

    Ok(response)
}
