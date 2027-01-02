//! Windows control payload for path-free project assets.

use arkham_config::{PluginDirection, decode_endpoint_snapshot, encode_endpoint_snapshot};
use arkham_plugin::HeldPlugin;
use bytes::{Buf, BufMut};
use secrecy::zeroize::Zeroizing;

use super::ProjectAssets;
use crate::Error;

// Version byte, root count and length-prefixed PEM bundles, then plugin count
// and records: direction byte, sized UTF-8 label, endpoint snapshot, and Wasm.
const VERSION: u8 = 1;
const FIELD_HEADER_BYTES: usize = size_of::<u32>();
const PLUGIN_HEADER_BYTES: usize = 1 + 3 * FIELD_HEADER_BYTES;

impl ProjectAssets {
  /// Encode assets for a bounded, authenticated Windows control frame.
  ///
  /// No files are opened. Treat the result as plaintext project material: do
  /// not log or persist it, and zeroize the frame buffer after transmission.
  ///
  /// # Errors
  ///
  /// Returns an error if a field cannot be represented in the asset format.
  pub fn encode(&self) -> Result<Vec<u8>, Error> {
    let mut frame = Zeroizing::new(vec![VERSION]);
    put_size(&mut frame, self.root_certs.len())?;
    for bundle in &self.root_certs {
      put_field(&mut frame, bundle)?;
    }
    put_size(&mut frame, self.plugins.len())?;
    for plugin in &self.plugins {
      frame.put_u8(match plugin.direction {
        PluginDirection::Both => 0,
        PluginDirection::Request => 1,
        PluginDirection::Response => 2,
      });
      put_field(&mut frame, plugin.name.as_bytes())?;
      let allow = Zeroizing::new(
        encode_endpoint_snapshot(&plugin.allow).map_err(|source| Error::ProjectPluginGrants {
          name: plugin.name.clone(),
          source: Box::new(source),
        })?,
      );
      put_field(&mut frame, &allow)?;
      put_field(&mut frame, &plugin.component)?;
    }
    Ok(std::mem::take(&mut *frame))
  }

  /// Decode the asset payload of an authenticated Windows control frame.
  ///
  /// All component and CA data is taken from the frame, never from paths.
  /// Zeroize the input frame buffer after decoding.
  ///
  /// # Errors
  ///
  /// Returns an error for unsupported or malformed frames and invalid plugin grants.
  pub fn decode(mut frame: &[u8]) -> Result<Self, Error> {
    if frame.try_get_u8().ok() != Some(VERSION) {
      return Err(Error::ProjectAssetFrame);
    }
    let count = take_count(&mut frame, FIELD_HEADER_BYTES)?;
    let mut root_certs = Vec::with_capacity(count);
    for _ in 0..count {
      root_certs.push(take_field(&mut frame)?.to_vec());
    }
    let count = take_count(&mut frame, PLUGIN_HEADER_BYTES)?;
    let mut plugins = Vec::with_capacity(count);
    for _ in 0..count {
      let direction = match frame.try_get_u8().ok() {
        Some(0) => PluginDirection::Both,
        Some(1) => PluginDirection::Request,
        Some(2) => PluginDirection::Response,
        _ => return Err(Error::ProjectAssetFrame),
      };
      let name = std::str::from_utf8(take_field(&mut frame)?).ok().ok_or(Error::ProjectAssetFrame)?;
      let allow = decode_endpoint_snapshot(take_field(&mut frame)?).map_err(|source| Error::ProjectPluginGrants {
        name: name.to_owned(),
        source: Box::new(source),
      })?;
      if allow.is_empty() {
        return Err(Error::ProjectAssetFrame);
      }
      plugins.push(HeldPlugin {
        name: name.to_owned(),
        component: take_field(&mut frame)?.to_vec(),
        allow,
        direction,
      });
    }
    if !frame.is_empty() {
      return Err(Error::ProjectAssetFrame);
    }
    Ok(Self { root_certs, plugins })
  }
}

fn put_size(frame: &mut Vec<u8>, size: usize) -> Result<(), Error> {
  frame.put_u32_le(u32::try_from(size).ok().ok_or(Error::ProjectAssetSize)?);
  Ok(())
}

fn put_field(frame: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
  put_size(frame, bytes.len())?;
  frame.extend_from_slice(bytes);
  Ok(())
}

fn take_size(frame: &mut &[u8]) -> Result<usize, Error> {
  let size = frame.try_get_u32_le().ok().ok_or(Error::ProjectAssetFrame)?;
  usize::try_from(size).ok().ok_or(Error::ProjectAssetFrame)
}

fn take_count(frame: &mut &[u8], min_record_bytes: usize) -> Result<usize, Error> {
  let count = take_size(frame)?;
  if count.checked_mul(min_record_bytes).is_none_or(|minimum| minimum > frame.len()) {
    return Err(Error::ProjectAssetFrame);
  }
  Ok(count)
}

fn take_field<'src>(frame: &mut &'src [u8]) -> Result<&'src [u8], Error> {
  let size = take_size(frame)?;
  let (field, tail) = frame.split_at_checked(size).ok_or(Error::ProjectAssetFrame)?;
  *frame = tail;
  Ok(field)
}

#[cfg(test)]
mod tests {
  use arkham_config::{Scheme, uri_match};

  use super::*;

  #[test]
  fn asset_frame_preserves_order_binary_bytes_and_plugin_selection_policy() {
    let assets = ProjectAssets {
      root_certs: vec![b"first\n".to_vec(), b"second\n".to_vec()],
      plugins: vec![
        HeldPlugin {
          name: "request".into(),
          component: b"\0asm\xff\n".to_vec(),
          allow: vec!["https://*.example.com:8443".parse().unwrap()],
          direction: PluginDirection::Request,
        },
        HeldPlugin {
          name: "response".into(),
          component: b"\0asm\x80".to_vec(),
          allow: vec!["http://api.example.com".parse().unwrap()],
          direction: PluginDirection::Response,
        },
      ],
    };
    let decoded = ProjectAssets::decode(&assets.encode().unwrap()).unwrap();
    assert_eq!(decoded.root_certs, assets.root_certs);
    let [request, response] = decoded.plugins.as_slice() else {
      panic!("expected request and response plugin records");
    };
    assert_eq!(request.name, "request");
    assert_eq!(request.component, b"\0asm\xff\n");
    assert_eq!(request.direction, PluginDirection::Request);
    assert!(uri_match(&request.allow, Scheme::Https, "api.example.com", 8443));
    assert!(!uri_match(&request.allow, Scheme::Https, "api.example.com", 443));
    assert_eq!(response.name, "response");
    assert_eq!(response.component, b"\0asm\x80");
    assert_eq!(response.direction, PluginDirection::Response);
    assert!(uri_match(&response.allow, Scheme::Http, "api.example.com", 80));
  }

  #[test]
  fn asset_frame_rejects_impossible_counts_truncation_and_trailing_data() {
    let mut frame = ProjectAssets::default().encode().unwrap();
    assert!(matches!(
      ProjectAssets::decode(&frame[..frame.len() - 1]),
      Err(Error::ProjectAssetFrame)
    ));
    frame.push(0);
    assert!(matches!(ProjectAssets::decode(&frame), Err(Error::ProjectAssetFrame)));
    let impossible_count = [VERSION, 0xff, 0xff, 0xff, 0xff];
    assert!(matches!(ProjectAssets::decode(&impossible_count), Err(Error::ProjectAssetFrame)));
  }
}
