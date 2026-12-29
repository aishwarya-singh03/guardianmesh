import pytest

pytest.importorskip("sklearn")
import joblib  # noqa: E402

from src.train_model import DEFAULTS, load_dataset, main, train  # noqa: E402


def _write(path, n=10):
    lines = ["url,label"]
    for i in range(n):
        lines.append(f"https://www.site{i}.com/page,0")
        lines.append(f"http://secure-login-verify-{i}.xyz/confirm,1")
    path.write_text("\n".join(lines) + "\n")


def test_train_saves_loadable_model_and_metrics(tmp_path):
    data = tmp_path / "d.csv"
    _write(data)
    result = train(data, "url", tmp_path / "out" / "m.joblib")
    assert result["train_rows"] + result["test_rows"] == 20
    assert {"accuracy", "precision", "recall", "f1"} <= result.keys()
    model = joblib.load(result["model_path"])
    assert list(model.predict(["http://secure-login-verify-99.xyz/confirm"])) in ([0], [1])


@pytest.mark.parametrize("kind", ["url", "email"])
def test_bundled_demo_data_trains_for_each_kind(tmp_path, kind):
    cfg = DEFAULTS[kind]
    result = train(cfg["data"], cfg["text_col"], tmp_path / f"{kind}.joblib")
    assert result["test_rows"] >= 4 and (tmp_path / f"{kind}.joblib").exists()


def test_rejects_single_class_missing_column_and_bad_labels(tmp_path):
    one = tmp_path / "one.csv"
    one.write_text("url,label\na.com,0\nb.com,0\n")
    with pytest.raises(ValueError, match="both classes"):
        load_dataset(one, "url")
    with pytest.raises(ValueError, match="CSV must have"):
        load_dataset(one, "text")
    bad = tmp_path / "bad.csv"
    bad.write_text("url,label\na.com,yes\nb.com,no\n")
    with pytest.raises(ValueError, match="label must be one of"):
        load_dataset(bad, "url")


def test_cli_prints_metrics_and_small_data_warning(tmp_path, capsys):
    assert main(["--kind", "email", "--out-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "email model" in out and "f1" in out and "not meaningful evidence" in out
    assert (tmp_path / "email_model.joblib").exists()


def test_cli_error_exit_code(tmp_path, capsys):
    assert main(["--data", str(tmp_path / "nope.csv"), "--out-dir", str(tmp_path)]) == 2
    assert "error" in capsys.readouterr().err


def _kaggle_style(path, n=20):
    lines = ["url,type"]
    for i in range(n):
        lines += [f"https://www.site{i}.com/page,benign", f"http://secure-login-verify-{i}.xyz/confirm,phishing",
                  f"http://dl{i}.example/a.exe,malware"]
    path.write_text("\n".join(lines) + "\n")


@pytest.mark.parametrize("model", ["rf", "logreg"])
def test_kaggle_preset_trains_with_both_models_and_skips_malware(tmp_path, model):
    f = tmp_path / "malicious_phish.csv"
    _kaggle_style(f)
    out = tmp_path / "m"
    assert main(["--dataset", "malicious-urls", "--data", str(f), "--model", model, "--out-dir", str(out)]) == 0
    assert (out / "url_model.joblib").exists()


def test_max_rows_subsamples_and_reports_data_stats(tmp_path):
    f = tmp_path / "malicious_phish.csv"
    _kaggle_style(f, n=50)
    result = train(f, "url", tmp_path / "m.joblib", "type", model="logreg", max_rows=40,
                   positive=("phishing",), negative=("benign",), strict=False)
    assert result["train_rows"] + result["test_rows"] == 40
    assert result["data"]["skipped_other_labels"] == 50 and result["data"]["kept"] == 100


def test_dataset_preset_requires_data_path(capsys):
    assert main(["--dataset", "malicious-urls"]) == 2
    assert "--dataset needs --data" in capsys.readouterr().err
