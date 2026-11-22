# CyberSentinel — Cybersecurity Investigation Dashboard

**Python Flask | Docker | GitHub Actions | Google Cloud Run | Postman**

CyberSentinel is a containerised cybersecurity investigation dashboard developed using Python Flask. The application allows users to analyse security indicators, retrieve network intelligence and generate investigation reports.

The project also implements a Continuous Integration and Continuous Delivery (CI/CD) workflow that automates application testing, Docker image creation and deployment to Google Cloud Run.

**Live Application:** https://cybersecurity-webapp-920150370786.europe-west1.run.app/

**GitHub Repository:** https://github.com/parabens2005/network-assignment

## Project Objectives

The main objectives of this project are to:

- Develop a functional cybersecurity investigation web application.
- Containerise the application using Docker.
- Maintain source code and version history through GitHub.
- Automate build, test and deployment processes using GitHub Actions.
- Store container images in Google Artifact Registry.
- Deploy the application to Google Cloud Run.
- Validate application endpoints using Postman.

## Features

**Security Indicator Investigation**

CyberSentinel supports three indicator types:

- **IP addresses:** Validate IPv4 and IPv6 addresses and retrieve public network routing information using RIPEstat.
- **Domain names:** Retrieve A, AAAA and MX DNS records using Google Public DNS.
- **SHA-256 hashes:** Validate file hashes and support VirusTotal reputation lookups when configured.

**Additional Features**

- Interactive web-based investigation dashboard.
- REST API endpoints for programmatic access.
- Application health monitoring.
- PDF investigation report generation.
- Input validation and error handling.
- API rate limiting.
- External intelligence integration.

Network metadata and DNS records are informational and do not independently establish whether an indicator is malicious.

## Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python 3.12 |
| Web framework | Flask |
| Application server | Gunicorn |
| Containerisation | Docker |
| Version control | Git and GitHub |
| CI/CD automation | GitHub Actions |
| Container registry | Google Artifact Registry |
| Cloud hosting | Google Cloud Run |
| Cloud region | europe-west1 |
| API testing | Postman |
| Automated testing | Python unittest |
| PDF generation | ReportLab |

## CI/CD Architecture

The automated deployment workflow follows this sequence:

1. A developer pushes code changes to the GitHub main branch.
2. GitHub Actions starts the CI/CD workflow.
3. Python dependencies are installed.
4. Automated unit tests are executed.
5. If the tests pass, the Docker image is built.
6. The image is tagged using the Git commit SHA.
7. The image is pushed to Google Artifact Registry.
8. Google Cloud Run deploys the new container revision.
9. The deployed application is available through HTTPS.

The pipeline uses Workload Identity Federation for authentication between GitHub Actions and Google Cloud, avoiding the need to store a long-lived Google Cloud service-account key.

**Workflow configuration:** `.github/workflows/deploy.yml`

## Repository Structure

```text
network-assignment/
├── .github/
│   └── workflows/
│       └── deploy.yml
├── services/
│   ├── indicators.py
│   ├── intelligence.py
│   └── reports.py
├── static/
├── templates/
├── app.py
├── Dockerfile
├── requirements.txt
├── test_app.py
├── test_cloud_run_safety.py
├── test_hash_intelligence.py
├── test_indicators.py
├── test_rate_limiting.py
├── test_reports.py
└── README.md
```

## Running the Application Locally

### Prerequisites

- Git
- Docker Desktop

### Step 1: Clone the repository

```bash
git clone https://github.com/parabens2005/network-assignment.git
cd network-assignment
```

### Step 2: Build the Docker image

```bash
docker build -t cybersentinel:local .
```

### Step 3: Run the container

```bash
docker run --rm -p 8081:8080 cybersentinel:local
```

### Step 4: Access the application

Open the following URL in your browser:

http://localhost:8081

Port 8081 is used on the host to avoid conflicts with other applications using port 8080.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Returns the CyberSentinel dashboard |
| GET | `/health` | Returns application health and version |
| POST | `/api/investigate` | Validates and investigates an indicator |
| POST | `/api/report` | Generates a PDF investigation report |

### Example: Health Check

**Request**

```http
GET /health
```

**Successful response**

```json
{
  "status": "healthy",
  "version": "1.1"
}
```

### Example: IP Investigation

**Endpoint:** `POST /api/investigate`

**Request body**

```json
{
  "type": "ip",
  "value": "8.8.8.8"
}
```

The application validates the indicator and attempts to retrieve available public network routing information.

## Automated Testing

The repository includes automated unit tests covering:

- Health and homepage endpoints.
- IP address, domain and hash validation.
- External intelligence provider responses.
- Invalid inputs and error handling.
- Rate limiting.
- PDF report generation.
- VirusTotal configuration safety on Cloud Run.

The recorded successful GitHub Actions workflow completed **20 Python unit tests**.

Tests can be executed locally using:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -v
```

The CI/CD workflow runs these tests before publishing and deploying a new image.

**GitHub Actions:** https://github.com/parabens2005/network-assignment/actions

## Postman API Validation

The deployed application was tested using Postman.

| Test Case | Expected HTTP Status |
|---|---|
| Health Check | 200 OK |
| Homepage | 200 OK |
| Valid IP Investigation | 200 OK |
| Invalid IP Investigation | 400 Bad Request |
| Unknown Endpoint | 404 Not Found |

These tests demonstrate successful request processing and appropriate handling of selected invalid requests.

## Deployment Details

| Setting | Value |
|---|---|
| Cloud provider | Google Cloud Platform |
| Deployment service | Cloud Run |
| Service name | cybersecurity-webapp |
| Region | europe-west1 |
| Container registry | Artifact Registry |
| Registry repository | network-assignment |
| Deployment trigger | Push to main branch |
| Container port | 8080 |

GitHub Actions automatically builds, publishes and deploys the container when the configured workflow completes successfully.

## Security Considerations

The application includes several security-related controls:

- Input validation for supported indicator types.
- HTTPS access through Google Cloud Run.
- Workload Identity Federation for CI/CD authentication.
- Rate limiting on investigation and reporting endpoints.
- Conditional use of external intelligence services.
- VirusTotal API integration disabled by default on public Cloud Run deployments.

VirusTotal requests require appropriate configuration and an API key. API keys should never be committed to the repository.

## Limitations and Future Improvements

CyberSentinel is a working project prototype rather than a fully hardened production investigation platform.

Potential improvements include:

- Authentication and role-based access control.
- Shared rate-limit storage for multiple cloud instances.
- Automated container vulnerability scanning.
- Additional API integration and functional tests.
- Post-deployment smoke testing.
- Centralised logging and monitoring.
- Improved dependency and supply-chain security.

## Project Status

**Version:** 1.1

The project includes a functioning Flask application, automated testing, Docker containerisation and a GitHub Actions workflow for deployment to Google Cloud Run.

The repository's workflow history records successful automated deployments, including an update triggered by a merged pull request.

## Author

**Rohan Ujjainwar**

MSc Cybersecurity  
Dublin Business School

**Module:** B9IS121 — Networks and Systems Administration

**Project:** CI/CD Automation and Cloud Deployment
