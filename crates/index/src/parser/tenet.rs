use std::{fs::File, path::PathBuf};

use frinet_db::flat::Time;
use memmap2::MmapOptions;

use crate::parser::{MemoryMode, ProgressReporter, RawEvent, TimedRawEvent, TraceParser};

pub struct TenetParser {
    path: PathBuf,
}

impl TenetParser {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl TraceParser for TenetParser {
    fn parse<EmitFn>(&mut self, progress: &mut dyn ProgressReporter, mut emit: EmitFn)
    where
        EmitFn: FnMut(RawEvent),
    {
        let file = File::open(&self.path).unwrap();
        let mmap = unsafe { MmapOptions::new().populate().map(&file).unwrap() };
        let buffer = &*mmap;

        progress.total(buffer.len());

        let mut time: Time = 0;

        let mut hex_buffer = Vec::new();

        let mut event_start = 0;
        let mut equal = usize::MAX;

        for idx in memchr::memchr3_iter(b'\n', b'=', b',', buffer) {
            let c = buffer[idx];

            match c {
                b',' | b'\n' => {
                    if c == b'\n' {
                        time += 1;
                        if time.is_multiple_of(1024) {
                            progress.current(idx);
                        }
                    }

                    let event_end = idx;
                    let key = &buffer[event_start..equal];

                    let value = &buffer[equal + "=0x".len()..event_end];
                    let value = str::from_utf8(value).unwrap();

                    match key {
                        b"mr" | b"mw" | b"mrw" => {
                            let mode = match key {
                                b"mr" => MemoryMode::Read,
                                b"mw" => MemoryMode::Write,
                                b"mrw" => MemoryMode::ReadWrite,
                                _ => unreachable!(),
                            };

                            let (addr, data) = value.split_once(":").unwrap();

                            let addr = u64::from_str_radix(addr, 16).unwrap();
                            if !data.is_empty() {
                                let required_len = data.len() / 2;
                                hex_buffer.resize(required_len, 0);
                                hex::decode_to_slice(data, &mut hex_buffer).unwrap();

                                emit(RawEvent::TimedEvent {
                                    time,
                                    event: TimedRawEvent::Memory {
                                        addr,
                                        bytes: &hex_buffer,
                                        mode,
                                    },
                                })
                            }
                        }
                        _ => {
                            let name = str::from_utf8(key).unwrap();
                            let value = u64::from_str_radix(value, 16).unwrap();

                            if name == "slide" {
                                emit(RawEvent::AslrSlide(value));
                            } else {
                                emit(RawEvent::TimedEvent {
                                    time,
                                    event: TimedRawEvent::Register { name, value },
                                });
                            }
                        }
                    }

                    event_start = idx + 1;
                }
                b'=' => {
                    equal = idx;
                }
                _ => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::PathBuf};

    use super::*;

    #[test]
    fn skips_memory_events_without_data() {
        let path = PathBuf::from(format!(
            "{}/frinet-tenet-parser-{}-empty-memory.tenet",
            std::env::temp_dir().display(),
            std::process::id(),
        ));
        fs::write(&path, b"pc=0x1,mr=0x10:aa,mw=0x20:,mrw=0x30:bb\n").unwrap();

        let mut parser = TenetParser::new(&path);
        let mut memory_events = Vec::new();
        parser.parse(&mut (), |event| {
            if let RawEvent::TimedEvent {
                event: TimedRawEvent::Memory { addr, bytes, mode },
                ..
            } = event
            {
                memory_events.push((addr, bytes.to_vec(), mode));
            }
        });

        fs::remove_file(path).unwrap();
        assert_eq!(memory_events.len(), 2);
        assert_eq!(memory_events[0].0, 0x10);
        assert_eq!(memory_events[0].1, [0xaa]);
        assert_eq!(memory_events[1].0, 0x30);
        assert_eq!(memory_events[1].1, [0xbb]);
    }
}
