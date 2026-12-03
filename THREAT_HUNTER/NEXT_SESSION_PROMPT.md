# Next session — continue from THREAT_HUNTER_FINAL.zip (Session 03 state)

Everything Django-dependent is written but UNVERIFIED (the Session 03 sandbox had no Django/network). Do NOT rebuild. In an environment with Django 4.2/5 + DRF installed:

1. `cd backend && python manage.py check && python manage.py makemigrations --check --dry-run` (expect "No changes detected"; if 0007 differs from models, regenerate it with makemigrations).
2. `python manage.py test hunter.tests.GeminiAssistantTests hunter.tests.AgentWorkflowRegressionTests hunter.tests.DatasetJobFinalisationRegressionTests` then the full `python manage.py test`. Fix failures; record real output in FINAL_TEST_REPORT.md.
3. Run the real Monday CSV through the UI; confirm status `completed`, 529,918 source rows, 437 invalid, 529,481 valid, results open.
4. Reproduce the Run Agent Workflow button on a processed dataset; capture `error_id` log line if it fails.
5. With a real `GEMINI_API_KEY`: chat, rename/delete, retry, and the contextual panel in all 8 modules.
6. `cd frontend && npm ci && npm test && npm run build`.
