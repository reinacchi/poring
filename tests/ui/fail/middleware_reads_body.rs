use poring::prelude::*;

fn main() {
    let _ = Poring::new()
        .middleware(|_body: String, next: Next| next.run())
        .post("/", || async { "x" });
}
