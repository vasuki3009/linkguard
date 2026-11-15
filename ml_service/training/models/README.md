Models are not committed (*.joblib is gitignored).

Regenerate from scratch:

    cd ml_service/training
    python build_dataset.py          # writes data/urls.csv (~30k rows)
    python train_v2.py --version v2_1  # writes models/v2_1/model.joblib + metrics.json
    python train_controls.py           # writes models/v2_1_controls/ (report, results, stats)

Training takes about 10 minutes on a laptop (dataset build ~2 min, model training ~8 min).
