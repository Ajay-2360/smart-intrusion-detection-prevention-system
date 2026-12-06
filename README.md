# SIDS GUARD — Smart Intrusion Detection & Autonomous Prevention System

[![Java](https://img.shields.io/badge/Java-23-orange?logo=openjdk&logoColor=white)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.2-6DB33F?logo=springboot&logoColor=white)](https://spring.io/projects/spring-boot)
[![Python](https://img.shields.io/badge/Python-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/ML-RandomForest%20%2B%20IsolationForest-F7931E?logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![MySQL](https://img.shields.io/badge/Database-MySQL%208-4479A1?logo=mysql&logoColor=white)](https://www.mysql.com/)
[![ML Accuracy](https://img.shields.io/badge/Real%20Dataset%20Accuracy-91%25-brightgreen)](#machine-learning-benchmarks)

**SIDS GUARD** is a full-stack cybersecurity Intrusion Detection & Autonomous Prevention System built as an **MCA Semester-I In-Sem Capstone Project** at **TIMSCDR (University of Mumbai)**. It inspects network traffic CSV datasets across multiple benchmark schemas (`CIC-IDS2017`, `UNSW-NB15`, `NSL-KDD`, Wireshark CSV, and unlabeled flow logs), detects cyber attacks using a vectorized Hybrid ML engine (`RandomForestClassifier` + `IsolationForest`), and isolates malicious source IPs in real time through an active Spring Security IPS firewall (`IpBlockingFilter`).

---

## System Architecture

![SIDS GUARD Architecture](docs/images/architecture.png)

---

## Key Features

### 1. User / Analyst Workspace (`ROLE_ANALYST`)
- **Multi-Format CSV Column Scanner:** Drag-and-drop CSV uploads up to `500 MB`. Automatically inspects every column header, handles headerless `41–43` column NSL-KDD files, and classifies unlabeled logs.
- **Hybrid Attack Classification:** Detects `DDoS`, `DoS`, `PortScan`, `Brute Force`, `Exploit`, `Fuzzing`, `Generic`, `Worm`, `SQL Injection`, `XSS`, `Command Injection`, and `Zero-Day Anomaly`.
- **Visual Breakdown & Export:** Interactive column-mapping pills, color-coded flow breakdown bar, raw JSON inspector, and downloadable JSON scan reports.
- **Personal Scan History & Account Safety:** Isolated personal threat history, connection verification, and BCrypt password management.

![User Scanner Demo](docs/images/user-scanner.png)

### 2. Admin SOC Command Center (`ROLE_ADMIN`)
- **SOC Analytics Dashboard:** Organization-wide threat KPIs, attack vector bar charts, severity breakdown (`CRITICAL` / `HIGH` / `LOW`), operator telemetry, and auto-refreshing stored threat logs.
- **Security Alerts Inbox:** Searchable alerts storing reporting user, attacker `sourceIp`, dataset filename, suspicious flow count, and mitigation message with 1-click acknowledge.
- **IPS Firewall Blacklist:** Automatic and manual attacker IP blocking enforced at the API perimeter via `IpBlockingFilter` (`HTTP 403`), with instant Lift Ban control.
- **User & Access Control:** Activate/Suspend accounts, switch roles (`ADMIN` / `ANALYST`), and manage operators.

![Admin SOC Analytics](docs/images/admin-analytics.png)

---

## Machine Learning Benchmarks

Trained on **218,305 real flow records** (`UNSW-NB15` 82,332 rows + `NSL-KDD` 125,973 rows + volumetric distributions) achieving **91% accuracy** on a stratified 20% test split (`43,661` unseen flows):

| Dataset | Rows / Columns | Scan Time | Suspicious Flows Detected |
| :--- | :--- | :--- | :--- |
| `UNSW-NB15` (Testing Set) | `82,332` rows / `45` cols | `4.17s` | `45,332` (`Generic`, `Exploit`, `Fuzzing`, `DoS`, `PortScan`, `Command Injection`, `Worm`) |
| `NSL-KDD` (`KDDTrain+` Headerless) | `125,973` rows / `43` cols | `6.57s` | `58,630` (`DoS`, `PortScan`, `Brute Force`, `Exploit`, etc.) |
| Unlabeled `UNSW-NB15` Subset (5k) | `5,000` rows / `43` cols | `0.55s` | `4,177` (Behavioral + Hybrid ML + Zero-Day Anomaly) |

---

## Tech Stack

- **Backend:** Java 23, Spring Boot 4.2, Spring Security, Stateless JWT (`jjwt`), Hibernate JPA
- **ML Microservice:** Python 3, FastAPI, Uvicorn, Scikit-Learn, Pandas, NumPy, Joblib
- **Database:** MySQL 8 (`sids_db`) + H2 In-Memory DB for isolated integration testing
- **Frontend:** HTML5, CSS3, Vanilla JavaScript
- **Testing:** JUnit 5, Spring MockMvc (`7/7` integration tests passing), FastAPI Swagger UI (`/docs`)

---

## Quick Setup & Run

### 1. Database Setup
Ensure MySQL 8 is running on `localhost:3306` (`root` / `root` or set `SPRING_DATASOURCE_*` env vars). Spring Boot auto-creates `sids_db`.

### 2. Python ML Engine (Port `8000`)
```bash
cd python-ml
python -m venv .venv
.venv\Scripts\activate
pip install fastapi uvicorn scikit-learn pandas numpy joblib python-multipart
python train_model.py
python app.py
```

### 3. Spring Boot Backend & Web UI (Port `8081`)
```bash
./mvnw spring-boot:run
```
Open **http://localhost:8081** (UI) and **http://localhost:8000/docs** (FastAPI Swagger).

### Default Demo Credentials
- **Admin SOC:** `admin@sids.local` / `admin123`
- **User / Analyst:** `analyst@sids.local` / `analyst123`

---

## Automated Testing
```bash
./mvnw test
```
Runs `BackendSpringApplicationTests` and `SidsSecurityAndDetectionTests` (`7/7` tests covering BCrypt auth, JWT RBAC isolation, labeled & unlabeled CSV scanning, IPS IP blocking/unblocking, user suspension, and Admin alert storage).

---

## Dataset References
- **UNSW-NB15:** https://research.unsw.edu.au/projects/unsw-nb15-dataset
- **NSL-KDD:** https://www.unb.ca/cic/datasets/nsl.html
- **CIC-IDS2017:** https://www.unb.ca/cic/datasets/ids-2017.html

---

## Team & Guidance
- **Ajay Chauhan** (Roll No. 29) — [@Ajay-2360](https://github.com/Ajay-2360)
- **Mithilesh Chaurasiya** (Roll No. 37)
- **Faculty Mentor:** Prof. Padma Mishra — *TIMSCDR, University of Mumbai (MCA Sem-I)*
