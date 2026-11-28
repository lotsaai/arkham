//! TCP vertical: the serve arm. `splice` is the decline path every vertical
//! hands to. The raw framing machine lives in `arkham-transport`.

pub(crate) mod transport;
