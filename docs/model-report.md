# VeriLink AI: Model Report

**Model version:** 1.0.0
**Trained:** 2026-12-02 09:06 UTC
**Selected model:** Logistic Regression (calibrated with isotonic regression)
**SHA-256 of the model file:** `ee31670b3ae139aa77905d490d79d40f9812cc8a83e47d434b3e67fbc04499d7`

This report is generated automatically by `ml/train.py`. Every number below comes from the last training run.

## 1. Data

| | Rows |
| --- | --- |
| Raw URLs (both datasets) | 247,225 |
| Invalid URLs removed | 43 |
| URLs with contradictory labels removed | 43 |
| Duplicates removed (after normalization) | 4,793 |
| **Final dataset** | **242,303** |

- hannousse/legitimate: 5,536
- hannousse/phishing: 5,298
- phiusiil/legitimate: 134,779
- phiusiil/phishing: 96,690

Split: 70% training, 10% calibration, 20% test, stratified by dataset and label. The test set is used only once, at the end.

**Label convention:** 1 = phishing. PhiUSIIL uses the opposite (1 = legitimate), so its labels are flipped in `ml/data_prep.py`.

## 2. Dataset bias found and fixed

![Dataset bias](images/ml-dataset-bias.png)

Every legitimate URL in PhiUSIIL is a bare homepage starting with `https://www.` and none has a path. A model trained on it alone learns "a path means phishing" and fails on real links. The fixes:

1. **Normalization:** `http://`, `https://`, `www.` and the trailing `/` are removed before the model reads a URL, and duplicates are judged after this.
2. **A second, realistic dataset:** Hannousse & Yahiouche's legitimate URLs include paths and plain-http sites. Because it is small, each of its rows counts 25× in training (sample weighting).
3. **Cross-dataset testing** (section 5) proves the effect.

## 3. Model comparison (5-fold cross-validation on 60,000 training rows)

| Model | Accuracy | Precision | Recall | F1 | ROC AUC | Seconds |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0.8940 | 0.9415 | 0.7977 | 0.8637 (± 0.0029) | 0.9367 | 227.7 |
| Decision Tree | 0.8443 | 0.8674 | 0.7440 | 0.8010 (± 0.0092) | 0.8872 | 207.1 |
| Random Forest | 0.8872 | 0.9543 | 0.7690 | 0.8516 (± 0.0053) | 0.9257 | 209.4 |

![Model comparison](images/ml-model-comparison.png)

Winner by F1: **Logistic Regression**. Logistic Regression and Decision Tree use the same 24 handcrafted features and TLD; Logistic Regression also reads one million hashed character patterns of the URL directly, while the trees read a 64-number summary of them.

## 4. Test results (20% hold-out, never seen during training)

Scores at the standard 0.5 cut-off:

| Test data | Accuracy | Precision | Recall | F1 | ROC AUC | False positive rate |
| --- | --- | --- | --- | --- | --- | --- |
| Whole test set | 0.9022 | 0.9761 | 0.7869 | 0.8714 | 0.9445 | 0.0140 |
| PhiUSIIL part (2023 phishing) | 0.9003 | 0.9782 | 0.7788 | 0.8672 | 0.9422 | 0.0125 |
| Hannousse part (realistic URLs) | 0.9423 | 0.9456 | 0.9358 | 0.9407 | 0.9815 | 0.0514 |

![Confusion matrix](images/ml-confusion-matrix.png)

### Calibration

![Reliability chart](images/ml-reliability.png)

Both curves stay close to the diagonal, so the scores are honest probabilities: a risk score of 80 means roughly 80% of similar links are phishing. Isotonic calibration on a separate calibration set keeps this true after training.

### Tuned cut-offs (risk score 0 to 100)

- **Safe:** below 20
- **Suspicious:** 20 to 78
- **Fake:** 79 and above

The Fake cut-off is the lowest score that keeps false alarms at or below 2% on the calibration set; the Suspicious cut-off catches at least 95% of phishing.

| True class | Safe | Suspicious | Fake |
| --- | --- | --- | --- |
| Legitimate | 84.5% | 15.3% | 0.2% |
| Phishing | 11.5% | 19.1% | 69.5% |

![Score bands](images/ml-score-bands.png)

## 5. Cross-dataset test (train on one dataset, test on the other)

| Experiment | Accuracy | False positive rate |
| --- | --- | --- |
| train phiusiil -> test hannousse | 0.6304 | 0.7094 |
| train hannousse -> test phiusiil | 0.8460 | 0.0137 |

![Cross-dataset](images/ml-cross-dataset.png)

A model trained on PhiUSIIL alone wrongly flags most real-world legitimate URLs; a model trained on the 2020 dataset alone misses much of today's phishing. Training on both, as VeriLink AI does, works on both.

## 6. What the model relies on

![Feature importance](images/ml-feature-importance.png)

Permutation importance: each input is shuffled on a test sample and the drop in ROC AUC is measured. "URL text patterns" are the character patterns of the normalized URL.

## 7. Honest limitations

- The model reads the URL text only. A phishing page on a clean-looking address can be missed.
- The datasets are from 2020 and 2023; phishing tactics change, so the model must be retrained from admin-approved reports.
- A phishing page hosted on a compromised, normally legitimate domain is hard to detect from the URL alone.
- In the website, transparent rule-based warning signs (IP address, `@` in the link, brand on the wrong domain, free hosting, link shorteners, look-alike letters) are applied on top of the model score (Step 7).

## 8. Data sources and credit

- Prasad, A. & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning.* Computers & Security, 136, 103545. Dataset: UCI Machine Learning Repository, PhiUSIIL Phishing URL Dataset. Licence: CC BY 4.0.
- Hannousse, A. & Yahiouche, S. (2021). *Towards benchmark datasets for machine learning based website phishing detection: An experimental study.* Engineering Applications of Artificial Intelligence, 104, 104347. Dataset: Mendeley Data, DOI 10.17632/c2gw7fy2j4.3, via the Hugging Face copy pirocheto/phishing-url (revision 1375d450d454). Licence: CC BY 4.0.

## 9. Reproduce

```
python -m ml.download_data
python -m ml.check_data
python -m ml.train
```

Environment: Python 3.14.2, scikit-learn 1.9.1, random seed 42.
