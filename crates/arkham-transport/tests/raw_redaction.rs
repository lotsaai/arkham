//! Exhaustive bounded comparison of streaming redaction and batch replacement.

use arkham_transport::{CredentialPair, Raw, Rewritten, Wire};

#[tokio::test]
async fn bounded_raw_redaction_matches_batch_replacement() {
  let responses: Vec<_> = words(7).collect();
  let mut output = Vec::new();
  for needle in words(4).skip(1) {
    for decoy in ["#", "##", "###", "####", "#####"] {
      let pair = CredentialPair {
        needle: needle.as_bytes().to_vec(),
        replacement: decoy.as_bytes().to_vec(),
        label: "fixture".into(),
      };
      for response in &responses {
        let expected = response.replace(needle.as_str(), decoy);
        let input = response.as_bytes();
        for cuts in 0..(1 << input.len().saturating_sub(1)) {
          let mut raw = Raw::from_pairs(vec![pair.clone()]);
          output.clear();
          let mut start = 0;
          for end in 1..=input.len() {
            if end == input.len() || cuts & (1 << (end - 1)) != 0 {
              append_emitted(&mut raw, &input[start..end], &mut output).await;
              start = end;
            }
          }
          append_emitted(&mut raw, &[], &mut output).await;
          assert_eq!(
            output,
            expected.as_bytes(),
            "needle={needle:?}, decoy={decoy:?}, response={response:?}, cuts={cuts:#b}"
          );
        }
      }
    }
  }
}

fn words(max_len: usize) -> impl Iterator<Item = String> {
  (0..=max_len).flat_map(|len| (0..(1 << len)).map(move |bits| (0..len).map(|i| if bits & (1 << i) == 0 { 'a' } else { 'b' }).collect()))
}

async fn append_emitted(raw: &mut Raw, chunk: &[u8], output: &mut Vec<u8>) {
  let (Rewritten::Emit(bytes), _) = raw.feed(chunk).await else {
    panic!("raw rewrite did not emit for {chunk:?}");
  };
  output.extend_from_slice(&bytes);
}
