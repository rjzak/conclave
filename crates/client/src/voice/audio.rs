// SPDX-License-Identifier: Apache-2.0

//! The microphone and speakers, through cpal: `CoreAudio` on macOS, WASAPI on Windows, and ALSA on
//! Linux and the BSDs (`PipeWire` and `PulseAudio` both provide ALSA devices).
//!
//! Devices run at whatever rate and channel count they prefer. Capture is mixed down to mono and
//! resampled to 48 kHz, then cut into 20 ms frames for the encoder; playback is the reverse.

use super::mixer::{Mixer, rms};
use conclave_common::voice::{FRAME_SAMPLES, SAMPLE_RATE};

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Result, anyhow};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, SampleFormat, SizedSample, Stream, StreamConfig};
use tokio::sync::mpsc;

/// Streaming linear-interpolation resampler. Plenty for speech, and cheap enough for an audio
/// callback.
pub(crate) struct Resampler {
    /// Input samples per output sample
    step: f64,

    /// Position of the next output sample, in input samples, where 0 is `last`
    position: f64,

    /// The last input sample of the previous chunk
    last: f32,
}

impl Resampler {
    pub fn new(from: u32, to: u32) -> Self {
        Self {
            step: f64::from(from) / f64::from(to),
            position: 0.0,
            last: 0.0,
        }
    }

    /// Resample a chunk, appending the output to `out`
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    pub fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        let Some(&final_sample) = input.last() else {
            return;
        };
        let len = input.len() as f64;
        while self.position < len {
            let index = self.position.floor();
            let fraction = (self.position - index) as f32;
            let index = index as usize;
            let before = if index == 0 {
                self.last
            } else {
                input[index - 1]
            };
            let after = input[index];
            out.push(before + (after - before) * fraction);
            self.position += self.step;
        }
        self.position -= len;
        self.last = final_sample;
    }
}

/// Turns microphone audio into 20 ms frames for the encoder
pub(crate) struct Capture {
    resampler: Resampler,
    pending: Vec<f32>,
    frames: mpsc::Sender<Vec<f32>>,

    /// Level of the latest frame (`f32` bits), for the speaking indicator
    level: Arc<AtomicU32>,
}

impl Capture {
    pub fn new(rate: u32, frames: mpsc::Sender<Vec<f32>>, level: Arc<AtomicU32>) -> Self {
        Self {
            resampler: Resampler::new(rate, SAMPLE_RATE),
            pending: Vec::with_capacity(FRAME_SAMPLES * 2),
            frames,
            level,
        }
    }

    /// Take mono samples at the device rate
    pub fn push(&mut self, mono: &[f32]) {
        self.resampler.process(mono, &mut self.pending);
        while self.pending.len() >= FRAME_SAMPLES {
            let frame: Vec<f32> = self.pending.drain(..FRAME_SAMPLES).collect();
            self.level.store(rms(&frame).to_bits(), Ordering::Relaxed);
            // A full queue means the encoder is behind; dropping a frame beats blocking the
            // audio thread.
            let _ = self.frames.try_send(frame);
        }
    }
}

/// Pulls mixed audio for the speakers
pub(crate) struct Playback {
    mixer: Arc<Mutex<Mixer>>,
    resampler: Resampler,
    buffer: VecDeque<f32>,
    chunk: Vec<f32>,
    resampled: Vec<f32>,
}

impl Playback {
    /// Mix this many 48 kHz samples at a time: 10 ms
    const CHUNK: usize = FRAME_SAMPLES / 2;

    pub fn new(rate: u32, mixer: Arc<Mutex<Mixer>>) -> Self {
        Self {
            mixer,
            resampler: Resampler::new(SAMPLE_RATE, rate),
            buffer: VecDeque::new(),
            chunk: vec![0.0; Self::CHUNK],
            resampled: Vec::new(),
        }
    }

    /// The next `count` mono samples at the device rate
    pub fn next(&mut self, count: usize) -> impl Iterator<Item = f32> + '_ {
        while self.buffer.len() < count {
            self.mixer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .mix(&mut self.chunk);
            self.resampled.clear();
            self.resampler.process(&self.chunk, &mut self.resampled);
            self.buffer.extend(&self.resampled);
        }
        self.buffer.drain(..count)
    }
}

/// The open microphone and speaker streams. cpal streams can't move between threads on every
/// platform, so they live on a thread of their own until this is dropped.
pub(crate) struct Devices {
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Devices {
    /// Open the default microphone and speakers. Returns the devices and any problems, such as
    /// there being no microphone; it fails only if neither direction works.
    pub fn open(
        frames: mpsc::Sender<Vec<f32>>,
        mixer: Arc<Mutex<Mixer>>,
        level: Arc<AtomicU32>,
    ) -> Result<(Self, Vec<String>)> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("conclave-voice-audio".into())
            .spawn(move || {
                let (streams, problems) = open_streams(frames, mixer, level);
                let opened = !streams.is_empty();
                let _ = ready_tx.send(problems);
                if opened {
                    // Until the sender is dropped.
                    let _ = stop_rx.recv();
                }
                drop(streams);
            })?;
        let devices = Self {
            stop: Some(stop_tx),
            thread: Some(thread),
        };
        let problems = ready_rx
            .recv()
            .map_err(|_| anyhow!("The audio thread stopped"))?;
        if problems.len() == 2 {
            return Err(anyhow!(problems.join("; ")));
        }
        Ok((devices, problems))
    }
}

impl Drop for Devices {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Open and start both streams, as far as possible
fn open_streams(
    frames: mpsc::Sender<Vec<f32>>,
    mixer: Arc<Mutex<Mixer>>,
    level: Arc<AtomicU32>,
) -> (Vec<Stream>, Vec<String>) {
    let host = cpal::default_host();
    let mut streams = Vec::new();
    let mut problems = Vec::new();
    match input_stream(&host, frames, level) {
        Ok(stream) => streams.push(stream),
        Err(e) => problems.push(format!("Microphone: {e}")),
    }
    match output_stream(&host, mixer) {
        Ok(stream) => streams.push(stream),
        Err(e) => problems.push(format!("Speakers: {e}")),
    }
    for problem in &problems {
        tracing::warn!("Voice audio: {problem}");
    }
    (streams, problems)
}

fn input_stream(
    host: &cpal::Host,
    frames: mpsc::Sender<Vec<f32>>,
    level: Arc<AtomicU32>,
) -> Result<Stream> {
    let device = host
        .default_input_device()
        .ok_or_else(|| anyhow!("none found"))?;
    let supported = device.default_input_config()?;
    let config = supported.config();
    let capture = Capture::new(config.sample_rate, frames, level);
    let stream = match supported.sample_format() {
        SampleFormat::F32 => build_input::<f32>(&device, &config, capture),
        SampleFormat::I16 => build_input::<i16>(&device, &config, capture),
        SampleFormat::U16 => build_input::<u16>(&device, &config, capture),
        SampleFormat::I32 => build_input::<i32>(&device, &config, capture),
        SampleFormat::U8 => build_input::<u8>(&device, &config, capture),
        SampleFormat::F64 => build_input::<f64>(&device, &config, capture),
        other => return Err(anyhow!("unsupported sample format {other}")),
    }?;
    stream.play()?;
    Ok(stream)
}

fn build_input<T>(
    device: &cpal::Device,
    config: &StreamConfig,
    mut capture: Capture,
) -> Result<Stream>
where
    T: SizedSample,
    f32: FromSample<T>,
{
    let channels = usize::from(config.channels.max(1));
    #[allow(clippy::cast_precision_loss)]
    let scale = 1.0 / channels as f32;
    let mut mono = Vec::new();
    Ok(device.build_input_stream::<T, _, _>(
        *config,
        move |data: &[T], _| {
            mono.clear();
            mono.extend(
                data.chunks(channels)
                    .map(|frame| frame.iter().map(|&s| s.to_sample::<f32>()).sum::<f32>() * scale),
            );
            capture.push(&mono);
        },
        |e| tracing::warn!("Microphone error: {e}"),
        None,
    )?)
}

fn output_stream(host: &cpal::Host, mixer: Arc<Mutex<Mixer>>) -> Result<Stream> {
    let device = host
        .default_output_device()
        .ok_or_else(|| anyhow!("none found"))?;
    let supported = device.default_output_config()?;
    let config = supported.config();
    let playback = Playback::new(config.sample_rate, mixer);
    let stream = match supported.sample_format() {
        SampleFormat::F32 => build_output::<f32>(&device, &config, playback),
        SampleFormat::I16 => build_output::<i16>(&device, &config, playback),
        SampleFormat::U16 => build_output::<u16>(&device, &config, playback),
        SampleFormat::I32 => build_output::<i32>(&device, &config, playback),
        SampleFormat::U8 => build_output::<u8>(&device, &config, playback),
        SampleFormat::F64 => build_output::<f64>(&device, &config, playback),
        other => return Err(anyhow!("unsupported sample format {other}")),
    }?;
    stream.play()?;
    Ok(stream)
}

fn build_output<T>(
    device: &cpal::Device,
    config: &StreamConfig,
    mut playback: Playback,
) -> Result<Stream>
where
    T: SizedSample + FromSample<f32>,
{
    let channels = usize::from(config.channels.max(1));
    Ok(device.build_output_stream::<T, _, _>(
        *config,
        move |data: &mut [T], _| {
            let count = data.len() / channels;
            for (frame, sample) in data.chunks_mut(channels).zip(playback.next(count)) {
                frame.fill(T::from_sample(sample));
            }
        },
        |e| tracing::warn!("Speaker error: {e}"),
        None,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resampling_keeps_the_duration() {
        for (from, to) in [
            (44_100, 48_000),
            (48_000, 44_100),
            (48_000, 48_000),
            (16_000, 48_000),
        ] {
            let mut resampler = Resampler::new(from, to);
            let mut out = Vec::new();
            // One second, in uneven chunks as a device would deliver it.
            let input = vec![0.25f32; from as usize];
            for chunk in input.chunks(437) {
                resampler.process(chunk, &mut out);
            }
            let expected = to as usize;
            assert!(
                out.len().abs_diff(expected) <= 1,
                "{from}→{to}: {} samples",
                out.len()
            );
            assert!(out[10..].iter().all(|s| (s - 0.25).abs() < 1e-6));
        }
    }

    #[test]
    fn capture_cuts_twenty_millisecond_frames() {
        let (tx, mut rx) = mpsc::channel(16);
        let level = Arc::new(AtomicU32::new(0));
        let mut capture = Capture::new(44_100, tx, level.clone());
        // 50 ms of audio.
        capture.push(&vec![0.5; 2205]);
        let mut frames = 0;
        while let Ok(frame) = rx.try_recv() {
            assert_eq!(frame.len(), FRAME_SAMPLES);
            frames += 1;
        }
        assert_eq!(frames, 2);
        assert!(f32::from_bits(level.load(Ordering::Relaxed)) > 0.4);
    }

    #[test]
    fn playback_delivers_what_the_device_asks_for() {
        let mixer = Arc::new(Mutex::new(Mixer::default()));
        let mut playback = Playback::new(44_100, mixer);
        for count in [1, 512, 441, 4096] {
            assert_eq!(playback.next(count).count(), count);
        }
    }
}
