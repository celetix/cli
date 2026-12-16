//! Rebuild SDK events from authenticated records, never from untrusted display fields.
//! Compare the canonical public event transcript before releasing any normal terminal.
#[cfg(test)]
mod tests;
use super::{BAD, Event, Kind, OUTPUT_LIMIT, Projection, Result, header};
use crate::inference::reply;
use futures_util::{Stream, StreamExt as _};
use hyper::header::HeaderMap;
use nodekit::session::output::stream::Decoder;
use sha2::{Digest as _, Sha256};

#[derive(Default)]
struct Transcript {
    hash: Sha256,
    bytes: usize,
}

impl Transcript {
    fn add(&mut self, mut e: Event) -> Result<()> {
        e.data.sort_all_objects();
        let wire = e.wire();
        if wire.len() > OUTPUT_LIMIT - self.bytes {
            return Err(BAD);
        }
        self.bytes += wire.len();
        self.hash.update((wire.len() as u64).to_be_bytes());
        self.hash.update(wire);
        Ok(())
    }
}

struct Restore {
    decoder: Option<Decoder>,
    wire: Projection,
    sdk: Projection,
    expected: Transcript,
    received: Transcript,
    terminal: Option<Vec<Event>>,
}

impl Restore {
    fn accept(&mut self, e: Event) -> Result<Vec<Event>> {
        if e.name.as_deref() == Some("error") || e.data.get("error").is_some() {
            return Err(BAD);
        }
        let record = self.wire.adapter.stream_record(&e).map(str::to_owned);
        self.received.add(e)?;
        let Some(record) = record else {
            return Ok(vec![]);
        };
        let h = header(&record, self.wire.binding)?;
        if h.kind == Kind::Text {
            let text = self
                .decoder
                .as_mut()
                .ok_or(BAD)?
                .decrypt_chunk(&record)
                .map_err(|_| BAD)?;
            for ev in self.wire.chunk(h, &record, &record)? {
                self.expected.add(ev)?;
            }
            self.sdk.chunk(h, &record, &text)
        } else {
            self.end(&record)?;
            Ok(vec![])
        }
    }

    fn end(&mut self, record: &str) -> Result<()> {
        let completion = self
            .decoder
            .take()
            .ok_or(BAD)?
            .finish(record)
            .map_err(|_| BAD)?;
        let length = matches!(
            completion.finish,
            nodekit::session::output::FinishReason::TokenLimit
        );
        let usage = completion
            .usage
            .map(|u| u.chat())
            .transpose()
            .map_err(|_| BAD)?;
        for ev in self.wire.finish(record, length, usage.as_ref())? {
            self.expected.add(ev)?;
        }
        self.terminal = Some(self.sdk.finish(record, length, usage.as_ref())?);
        Ok(())
    }

    fn complete(self) -> Result<Vec<Event>> {
        if self.received.hash.finalize() != self.expected.hash.finalize() {
            return Err(BAD);
        }
        self.terminal.ok_or(BAD)
    }
}

/// The encrypted projection is deterministic from the verified records and original provider request.
pub fn verified<S: Stream<Item = Result<Event>>>(
    events: S,
    decoder: reply::Decoder,
    key: &[u8; 32],
    usage: bool,
) -> impl Stream<Item = Result<Event>> + use<S> {
    let chain = Decoder::new(key, decoder.context);
    restore_events(events, decoder, chain, usage, None)
}

/// Authenticate the model before constructing SDK success headers. Each
/// emitted delta is authenticated; completion still requires clean EOF.
/// # Errors
/// Refuses a missing or invalid model record and never falls back to v1.
pub fn verified_bound<S: Stream<Item = Result<Event>>>(
    events: S,
    decoder: reply::Decoder,
    key: &[u8; 32],
    usage: bool,
    headers: &HeaderMap,
) -> Result<(HeaderMap, impl Stream<Item = Result<Event>> + use<S>)> {
    let (sdk, record) = decoder.open_model(key, headers)?;
    Ok((
        sdk,
        restore_events(
            events,
            decoder,
            record.decoder(key),
            usage,
            Some(record.hash()),
        ),
    ))
}

fn restore_events<S: Stream<Item = Result<Event>>>(
    events: S,
    decoder: reply::Decoder,
    chain: Decoder,
    usage: bool,
    binding: Option<[u8; 32]>,
) -> impl Stream<Item = Result<Event>> {
    let mut restore = Restore {
        decoder: Some(chain),
        wire: Projection::new(decoder.sealed, usage, true, binding),
        sdk: Projection::new(decoder.plain, usage, false, binding),
        expected: Transcript::default(),
        received: Transcript::default(),
        terminal: None,
    };
    async_stream::try_stream! {
        futures_util::pin_mut!(events);
        while let Some(event) = events.next().await {
            for output in restore.accept(event?)? { yield output; }
        }
        // Only a clean transport end plus the exact authenticated provider projection can finish.
        for output in restore.complete()? { yield output; }
    }
}
