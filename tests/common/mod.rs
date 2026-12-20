//! 名前指定のテスト用に、固有のプロセス名で最大 60 秒待つ子を用意する。

use std::path::Path;
use std::process::{Command, Stdio};

/// Ubuntu のマルチコール版 /bin/sleep は別名のリンクから起動すると即座に終了する。
/// テストバイナリ自身をリンク経由で実行すれば、comm がリンク名になり、
/// システムコマンドの実装にも依存しない。
pub fn link_sleeper(path: &Path) {
    let binary = std::env::current_exe().expect("テストバイナリのパスを取得できるべき");
    std::os::unix::fs::symlink(binary, path).expect("テスト用の symlink を作成できるべき");
}

pub fn sleeper(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.args(["--ignored", "--exact", "common::wait_for_signal"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

#[test]
#[ignore = "名前指定のテストが子プロセスとして起動する"]
fn wait_for_signal() {
    std::thread::sleep(std::time::Duration::from_secs(60));
}
