// SPDX-FileCopyrightText: 2026 libarchive_oxide contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checks the proposed OSS-Fuzz bundle.

#[test]
fn image_clones_the_main_repository_of_the_project() {
    let cloned = include_str!("../../oss-fuzz/Dockerfile")
        .split_whitespace()
        .find(|word| word.starts_with("https://github.com/"));
    let main_repository = include_str!("../../oss-fuzz/project.yaml")
        .lines()
        .find_map(|line| line.strip_prefix("main_repo: "))
        .map(|address| address.trim_matches('"'));

    assert!(main_repository.is_some());
    assert_eq!(cloned, main_repository);
}
