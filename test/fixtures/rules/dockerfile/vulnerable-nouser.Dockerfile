# ruleid: relacel.dockerfile.iac-unpinned-image.base-image-unpinned, relacel.dockerfile.iac-root-user.missing-user
FROM python
WORKDIR /app
COPY requirements.txt .
# ruleid: relacel.dockerfile.tls-verification-disabled.insecure-download
RUN pip install --trusted-host pypi.internal.example.com -r requirements.txt
# ruleid: relacel.dockerfile.iac-insecure-transport.plain-http-download
RUN wget -q http://mirror.example.com/data.csv -O /app/data.csv
COPY . .
# ruleid: relacel.dockerfile.iac-healthcheck.missing-healthcheck
HEALTHCHECK NONE
CMD ["python", "app.py"]
