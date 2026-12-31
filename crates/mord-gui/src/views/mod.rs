pub mod apps_view;
pub mod engine_view;
pub mod interfaces_view;
pub mod profiles_view;
pub mod sidebar;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NavTab {
    Apps,
    Profiles,
    Interfaces,
    Engine,
}
