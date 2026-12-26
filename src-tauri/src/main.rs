#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    synclink_kvm_lib::run();
}
