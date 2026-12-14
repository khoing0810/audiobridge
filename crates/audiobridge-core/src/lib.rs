#![forbid(unsafe_code)]

//! AudioBridge core library: `AB01` AEAD protocol, `VBAN` codec, DSP safety,
//! transport security policies, configuration, and safe PipeWire config generation.

pub mod config;
pub mod crypto;
pub mod dsp;
pub mod pipewire;
pub mod protocol;
pub mod transport;
pub mod vban;
