//! The icon and name that Windows shows for the app.
fn main() {
    println!("cargo:rerun-if-changed=app/icon.ico");
    #[cfg(windows)]
    {
        let mut w = winresource::WindowsResource::new();
        w.set_icon("app/icon.ico").set("ProductName", "Helper Bot").set("FileDescription", "Helper Bot");
        w.compile().expect("the icon could not be added");
    }
}
