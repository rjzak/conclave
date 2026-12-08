// SPDX-License-Identifier: Apache-2.0

//! Decode and mix everyone's voice into one stream.
//!
//! Each speaker gets a jitter buffer: packets are held, by sequence number, until a few frames
//! have built up, then decoded in order as the output device asks for audio. A missing frame
//! is concealed by Opus's packet-loss concealment once later frames show it isn't just late. If
//! too much builds up (the speaker's clock runs fast, or a burst arrives after a stall) the
//! oldest frames are dropped so latency stays bounded.

use conclave_common::voice::{FRAME_SAMPLES, SAMPLE_RATE};

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use opus::{Channels, Decoder};

/// Frames buffered before a speaker starts (or restarts) playing: 60 ms
const START_FRAMES: usize = 3;

/// Frames buffered beyond which the oldest are dropped: 240 ms
const MAX_FRAMES: usize = 12;

/// A gap of more frames than this is skipped over rather than concealed
const MAX_CONCEALED: u32 = 3;

/// RMS level above which a frame counts as speech, for the speaking indicator
pub const SPEAKING_LEVEL: f32 = 0.02;

/// How long the speaking indicator stays lit after the last speech
pub const SPEAKING_HOLD: Duration = Duration::from_millis(300);

/// Largest Opus frame, 120 ms, in samples
const MAX_DECODED: usize = SAMPLE_RATE as usize / 1000 * 120;

/// Root-mean-square level of some samples
#[must_use]
pub fn rms(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    #[allow(clippy::cast_precision_loss)]
    let len = samples.len() as f32;
    (samples.iter().map(|s| s * s).sum::<f32>() / len).sqrt()
}

/// One speaker's jitter buffer and decoder
struct Speaker {
    decoder: Decoder,

    /// Packets waiting to be decoded, by sequence number
    packets: BTreeMap<u32, Vec<u8>>,

    /// Sequence number to decode next, once playing
    next: Option<u32>,

    /// Decoded samples not yet played
    pcm: VecDeque<f32>,

    /// Whether enough was buffered to start playing; cleared when the buffer runs dry
    playing: bool,

    /// When this speaker last sent something above [`SPEAKING_LEVEL`]
    last_speech: Option<Instant>,

    /// Room to decode one frame into, kept so the audio thread doesn't allocate
    scratch: Box<[f32]>,
}

impl Speaker {
    fn new() -> Option<Self> {
        Some(Self {
            decoder: Decoder::new(SAMPLE_RATE, Channels::Mono).ok()?,
            packets: BTreeMap::new(),
            next: None,
            pcm: VecDeque::new(),
            playing: false,
            last_speech: None,
            scratch: vec![0.0; MAX_DECODED].into_boxed_slice(),
        })
    }

    fn push(&mut self, sequence: u32, opus: Vec<u8>) {
        if self.next.is_some_and(|next| sequence < next) {
            return; // too late: already played or concealed
        }
        self.packets.insert(sequence, opus);
        while self.packets.len() > MAX_FRAMES {
            if let Some((dropped, _)) = self.packets.pop_first() {
                self.next = Some(dropped.wrapping_add(1));
            }
        }
    }

    /// Decode a packet, or conceal a lost one if `opus` is empty
    fn decode(&mut self, opus: &[u8]) {
        let out = if opus.is_empty() {
            &mut self.scratch[..FRAME_SAMPLES]
        } else {
            &mut self.scratch[..]
        };
        match self.decoder.decode_float(opus, out, false) {
            Ok(samples) => {
                let samples = &self.scratch[..samples];
                if !opus.is_empty() && rms(samples) > SPEAKING_LEVEL {
                    self.last_speech = Some(Instant::now());
                }
                self.pcm.extend(samples);
            }
            Err(e) => tracing::debug!("Undecodable voice frame: {e}"),
        }
    }

    /// Add this speaker's next `out.len()` samples into `out`
    fn render(&mut self, out: &mut [f32]) {
        if !self.playing {
            if self.packets.len() < START_FRAMES {
                return;
            }
            self.playing = true;
            self.next = self.packets.first_key_value().map(|(seq, _)| *seq);
        }
        while self.pcm.len() < out.len() {
            let Some(next) = self.next else { break };
            if let Some(opus) = self.packets.remove(&next) {
                self.decode(&opus);
                self.next = Some(next.wrapping_add(1));
            } else if let Some((&first, _)) = self.packets.first_key_value() {
                if first.wrapping_sub(next) > MAX_CONCEALED {
                    self.next = Some(first);
                } else {
                    self.decode(&[]);
                    self.next = Some(next.wrapping_add(1));
                }
            } else {
                // Ran dry: play what's left, then wait to build the buffer up again.
                self.playing = false;
                break;
            }
        }
        let count = self.pcm.len().min(out.len());
        for (out, sample) in out.iter_mut().zip(self.pcm.drain(..count)) {
            *out += sample;
        }
    }
}

/// Everyone's voice, mixed
#[derive(Default)]
pub struct Mixer {
    speakers: HashMap<u16, Speaker>,
}

impl Mixer {
    /// A speaker's (decrypted) Opus frame arrived
    pub fn push(&mut self, sender: u16, sequence: u32, opus: Vec<u8>) {
        if let std::collections::hash_map::Entry::Vacant(entry) = self.speakers.entry(sender) {
            let Some(speaker) = Speaker::new() else {
                return;
            };
            entry.insert(speaker);
        }
        if let Some(speaker) = self.speakers.get_mut(&sender) {
            speaker.push(sequence, opus);
        }
    }

    /// Fill `out` with the next 48 kHz mono samples of everyone mixed together
    pub fn mix(&mut self, out: &mut [f32]) {
        out.fill(0.0);
        for speaker in self.speakers.values_mut() {
            speaker.render(out);
        }
        for sample in out {
            *sample = sample.clamp(-1.0, 1.0);
        }
    }

    /// Forget a speaker who left
    pub fn remove(&mut self, sender: u16) {
        self.speakers.remove(&sender);
    }

    /// Whether a speaker is talking right now
    #[must_use]
    pub fn speaking(&self, sender: u16) -> bool {
        self.speakers
            .get(&sender)
            .and_then(|speaker| speaker.last_speech)
            .is_some_and(|at| at.elapsed() < SPEAKING_HOLD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opus::{Application, Encoder};

    /// Opus frames of a 440 Hz tone
    fn tone(frames: usize) -> Vec<Vec<u8>> {
        let mut encoder = Encoder::new(SAMPLE_RATE, Channels::Mono, Application::Voip).unwrap();
        let mut t = 0usize;
        (0..frames)
            .map(|_| {
                #[allow(clippy::cast_precision_loss)]
                let pcm: Vec<f32> = (0..FRAME_SAMPLES)
                    .map(|_| {
                        t += 1;
                        0.5 * (t as f32 * 440.0 * std::f32::consts::TAU / SAMPLE_RATE as f32).sin()
                    })
                    .collect();
                encoder.encode_vec_float(&pcm, 4000).unwrap()
            })
            .collect()
    }

    #[test]
    fn nothing_plays_until_a_few_frames_are_buffered() {
        let frames = tone(START_FRAMES);
        let mut mixer = Mixer::default();
        let mut out = vec![0.0; FRAME_SAMPLES];
        for (seq, frame) in frames.iter().enumerate().take(START_FRAMES - 1) {
            mixer.push(1, u32::try_from(seq).unwrap(), frame.clone());
        }
        mixer.mix(&mut out);
        assert!(rms(&out) < f32::EPSILON);

        mixer.push(1, 2, frames[2].clone());
        mixer.mix(&mut out);
        mixer.mix(&mut out); // Opus takes a few ms to ramp up
        assert!(rms(&out) > 0.1, "level {}", rms(&out));
        assert!(mixer.speaking(1));
        assert!(!mixer.speaking(2));
    }

    #[test]
    fn frames_out_of_order_play_in_order() {
        let frames = tone(6);
        let mut mixer = Mixer::default();
        for seq in [1, 0, 3, 2, 5, 4] {
            mixer.push(1, seq, frames[seq as usize].clone());
        }
        let speaker = &mixer.speakers[&1];
        assert_eq!(
            speaker.packets.keys().copied().collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4, 5]
        );
        let mut out = vec![0.0; FRAME_SAMPLES * 6];
        mixer.mix(&mut out);
        assert!(mixer.speakers[&1].packets.is_empty());
    }

    #[test]
    fn a_lost_frame_is_concealed_and_a_late_one_dropped() {
        let frames = tone(8);
        let mut mixer = Mixer::default();
        for seq in [0u32, 1, 2, 4, 5] {
            mixer.push(1, seq, frames[seq as usize].clone());
        }
        // Frames 0–2, frame 3 concealed, then 4 and 5.
        let mut out = vec![0.0; FRAME_SAMPLES * 6];
        mixer.mix(&mut out);
        assert_eq!(mixer.speakers[&1].next, Some(6));

        // Frame 3 finally turns up, after it was concealed.
        mixer.push(1, 3, frames[3].clone());
        assert!(mixer.speakers[&1].packets.is_empty());
    }

    #[test]
    fn latency_is_bounded() {
        let frames = tone(MAX_FRAMES + 10);
        let mut mixer = Mixer::default();
        for (seq, frame) in frames.iter().enumerate() {
            mixer.push(1, u32::try_from(seq).unwrap(), frame.clone());
        }
        assert_eq!(mixer.speakers[&1].packets.len(), MAX_FRAMES);
    }

    #[test]
    fn speakers_are_mixed_and_removed() {
        let frames = tone(START_FRAMES);
        let mut mixer = Mixer::default();
        for sender in [1, 2] {
            for (seq, frame) in frames.iter().enumerate() {
                mixer.push(sender, u32::try_from(seq).unwrap(), frame.clone());
            }
        }
        let mut out = vec![0.0; FRAME_SAMPLES];
        mixer.mix(&mut out);
        assert!(out.iter().all(|s| (-1.0..=1.0).contains(s)));
        mixer.remove(1);
        assert_eq!(mixer.speakers.len(), 1);
    }
}
