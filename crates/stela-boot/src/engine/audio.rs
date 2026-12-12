//! The host's USB audio output behind the guest's USB speaker
//! (`stela_soc::usb::audio`): the frames macOS sends to its UAC2 output are
//! played on the first host USB audio device the probe left to Stela, at
//! 48 kHz stereo, with silence keeping the stream alive between bursts.
//!
//! The sink tolerates the two clocks drifting (`stela_drivers::usb::audio::
//! sink`): it holds 40 to 120 ms, drops frames past the high mark and adds
//! silence below the low one, so a service turn that comes late never stops
//! the sound. A stream starts with the guest's first frames and stops once
//! the guest stops streaming and what it holds has played. A failed start,
//! or an owner that reports itself poisoned, ends the sink, reported once;
//! the guest's device stays, silent.
//!
//! The host controller's registers and DMA pages are reached through the
//! loader's identity root, so the sink is made and dropped in it
//! ([`super::network::in_loader_root`]).
use super::{network, output};
use alloc::{vec, vec::Vec};
use stela_drivers::usb::audio::{
    Native, UsbAudio,
    sink::{Note, Sink},
};
use stela_soc::machine::AppleDevices;

/// Frames one pump may take from the guest: 100 ms, more than the speaker's
/// ring holds in one service period.
const TAKE_FRAMES: usize = 4800;

pub(super) struct HostAudio {
    sink: Option<Sink<Native>>,
    root: u64,
    frames: Vec<[i32; 2]>,
    /// Frames the last take moved into `frames`.
    taken: usize,
    /// What the guest's speaker streamed when last pumped.
    streaming: bool,
    /// Whether a program line about the sink was printed.
    reported: bool,
}

impl HostAudio {
    /// The sink for `owner`, or none when the device offers no 48 kHz
    /// playback format: the next host audio device is tried, and the
    /// guest's speaker stays silent when none fits.
    pub(super) fn new(owner: UsbAudio, root: u64) -> Option<Self> {
        let mut made = None;
        network::in_loader_root(root, || made = Sink::new(owner));
        let sink = match made {
            Some(sink) => {
                output::arguments(format_args!(
                    "AUDIO guest speaker plays on a host USB audio device\n"
                ));
                Some(sink)
            }
            None => {
                output::arguments(format_args!(
                    "AUDIO a host USB audio device has no 48 kHz playback format; the next \
                     output is tried\n"
                ));
                return None;
            }
        };
        Some(Self {
            sink,
            root,
            frames: vec![[0; 2]; TAKE_FRAMES],
            taken: 0,
            streaming: false,
            reported: false,
        })
    }

    /// Take what the guest's speaker sent since the last take, when it has
    /// enough new frames or its streaming state changed: the state to play
    /// in, or `None` when there is nothing to do.
    pub(super) fn take(&mut self, devices: &mut AppleDevices) -> Option<bool> {
        let due = devices.audio_due();
        let streaming = devices.audio_streaming();
        // The guest stopping is a take of its own: what it sent last plays
        // and the stream ends.
        if !due && streaming == self.streaming {
            return None;
        }
        self.taken = devices.audio_take(&mut self.frames);
        self.streaming = streaming;
        Some(streaming)
    }

    /// Write what [`Self::take`] took to the host's audio device, keeping
    /// its stream fed; a turn between frames only polls the owner.
    pub(super) fn play(&mut self) {
        let streaming = self.streaming;
        let taken = self.taken;
        self.taken = 0;
        let Some(sink) = self.sink.as_mut() else {
            return;
        };
        sink.push(&self.frames[..taken], streaming);
        for note in sink.take_notes() {
            match note {
                Note::Started { channels, bits, .. } => output::arguments(format_args!(
                    "AUDIO stream started {channels} channel(s), {bits}-bit\n"
                )),
                Note::Stopped => {
                    output::arguments(format_args!("AUDIO stream stopped: the guest stopped\n"))
                }
                Note::Interrupted(error) => {
                    if !core::mem::replace(&mut self.reported, true) {
                        output::arguments(format_args!(
                            "AUDIO stream interrupted: {error:?}; the next frames restart it\n"
                        ));
                    }
                }
                Note::Failed(error) => {
                    if !core::mem::replace(&mut self.reported, true) {
                        output::arguments(format_args!(
                            "AUDIO the host's audio device failed: {error:?}; the guest's \
                             speaker stays silent\n"
                        ));
                    }
                }
            }
        }
        if sink.failed() && !core::mem::replace(&mut self.reported, true) {
            output::arguments(format_args!(
                "AUDIO the host's audio device failed; the guest's speaker stays silent\n"
            ));
        }
    }
}

impl Drop for HostAudio {
    fn drop(&mut self) {
        // The owner closes its endpoints through the xHCI, whose registers
        // only the loader's root maps.
        if let Some(sink) = self.sink.take() {
            network::in_loader_root(self.root, || drop(sink));
        }
    }
}
