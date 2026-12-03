# AI-Driven Cyber Threat Hunting for Hybrid Cloud Environments

**A Dataset-Based Anomaly Detection Prototype**

An AI-driven cybersecurity project designed to analyze network traffic, identify suspicious activities, detect potential anomalies, and support threat investigation through a multi-agent architecture.

## Overview

Cyber Threat Hunter is a dataset-based threat detection and investigation prototype developed to explore how AI and machine learning can support cybersecurity operations in hybrid cloud environments.

The system analyzes network traffic data and organizes security analysis into specialized agents. Each agent focuses on a different stage of the threat-hunting process, helping users understand suspicious network behavior, examine attack patterns, assess risks, and investigate potential threats.

The project uses the CICIDS2017 dataset for network traffic analysis and anomaly detection.

## Key Features

- **Network Traffic Analysis:** Examines network traffic records and relevant features.
- **Anomaly Detection:** Identifies unusual network behavior using machine learning techniques.
- **Attack Pattern Analysis:** Analyzes suspicious activity and potential attack patterns.
- **Threat Intelligence:** Supports threat-related analysis and contextual investigation.
- **Risk Assessment:** Evaluates identified threats and their potential risk.
- **Investigation and Response:** Organizes investigation findings and supports response-related workflows.

## Multi-Agent Architecture

The project is organized into six specialized agents:

| Agent | Responsibility |
|---|---|
| Network Traffic Analysis Agent | Analyzes network traffic |
| Anomaly Detection Agent | Identifies unusual traffic patterns |
| Attack Pattern Analysis Agent | Examines potential attack behavior |
| Threat Intelligence Agent | Supports threat intelligence analysis |
| Risk Assessment Agent | Assesses potential security risks |
| Investigation and Response Agent | Supports threat investigation workflows |

These agents work together to provide a structured threat-hunting workflow.

## Technology Stack

**Frontend**
- React
- Vite
- JavaScript
- HTML and CSS

**Backend**
- Python
- Django
- Django REST Framework

**Machine Learning and Data Analysis**
- CICIDS2017 Dataset
- Machine Learning-based anomaly detection
- Python data-processing tools

**Development Tools**
- Visual Studio Code
- Git and GitHub

## Dataset

The project uses the **CICIDS2017 dataset**, which contains labeled network traffic data representing benign activities and different types of attacks.

The dataset is used for traffic analysis, model development, and anomaly detection experiments.

This is a dataset-based prototype. It does not require physical network sensors or represent a fully deployed real-time production monitoring system.

## Project Structure

The repository contains separate components for the frontend, backend, agents, data processing, and supporting functionality.

```text
cyber-threat-hunter/
│
└── THREAT_HUNTER/
    ├── agents/
    ├── backend/
    ├── capture/
    ├── tests/
    ├── .env.example
    └── ...
```

*The structure above highlights selected project directories rather than every file.*

## Getting Started

### 1. Clone the Repository

```bash
git clone https://github.com/Vyshnavi262007/cyber-threat-hunter.git
```

### 2. Navigate to the Project

```bash
cd cyber-threat-hunter/THREAT_HUNTER
```

### 3. Configure Environment Variables

Use `.env.example` as a reference for the environment variables required by the project.

Create your own local `.env` file and configure the required values.

**Important:** Never commit API keys, passwords, tokens, or other credentials to GitHub.

### 4. Install Dependencies and Run

Install the Python and frontend dependencies using the dependency files included in their respective project directories. Configure and start the backend and frontend according to the project setup.

## Project Status

This repository contains an academic prototype developed to explore AI-driven cybersecurity analysis, network anomaly detection, and multi-agent threat investigation.

## Future Enhancements

- Integration with live network traffic sources.
- Improved anomaly detection models.
- Expanded threat intelligence integrations.
- More advanced threat visualization and investigation workflows.
- Further evaluation across different network traffic datasets.

## Author

**Vyshnavi Ponapati**

- GitHub: https://github.com/Vyshnavi262007
- LinkedIn: https://www.linkedin.com/in/vyshnavi-ponapati-545901320/
- Portfolio: https://incredible-semifreddo-d1392b.netlify.app/

---

*Developed as a cybersecurity and AI project exploring intelligent threat detection and investigation in hybrid cloud environments.*
