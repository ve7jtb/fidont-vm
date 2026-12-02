//! FIDOn't (OpenSK CTAP 2.3) library modules: USB CTAPHID, USB CCID (`FunctionFS`),
//! ISO 7816-4 Extended APDUs, and GlobalPlatform `SCP11b` + Experimental `EXP-GP-KEM` Secure Channels.

extern crate alloc;

pub mod ccid;
pub mod control;
pub mod env;
pub mod gpio;
pub mod hid;
pub mod scp;
pub mod touchly;
pub mod vendor;
