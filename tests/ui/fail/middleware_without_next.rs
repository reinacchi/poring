use poring::prelude::*;

async fn forgot_next(_headers: HeaderMap) -> &'static str {
    "x"
}

fn main() {
    let _ = Poring::new().middleware(forgot_next);
}
