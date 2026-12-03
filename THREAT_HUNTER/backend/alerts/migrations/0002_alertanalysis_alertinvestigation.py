import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('alerts', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='AlertAnalysis',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('created_at', models.DateTimeField(auto_now_add=True, db_index=True)),
                ('provider', models.CharField(max_length=30)),
                ('model', models.CharField(max_length=100)),
                ('prompt_version', models.CharField(max_length=10)),
                ('input_hash', models.CharField(db_index=True, max_length=64)),
                ('analysis', models.JSONField()),
                ('alert', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='analyses', to='alerts.alert')),
            ],
            options={
                'ordering': ['-id'],
                'constraints': [models.UniqueConstraint(fields=('alert', 'input_hash'), name='unique_analysis_per_input')],
            },
        ),
        migrations.CreateModel(
            name='AlertInvestigation',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('status', models.CharField(choices=[('new', 'New'), ('in_review', 'In review'), ('confirmed_threat', 'Confirmed threat'), ('false_positive', 'False positive'), ('closed', 'Closed')], default='new', max_length=20)),
                ('analyst_note', models.TextField(blank=True, default='')),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('alert', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name='investigation', to='alerts.alert')),
            ],
        ),
    ]
