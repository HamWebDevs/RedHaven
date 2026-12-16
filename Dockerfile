FROM python:3.12-slim

WORKDIR /app
COPY src ./src
COPY examples ./examples
ENV PYTHONPATH=/app/src PYTHONUNBUFFERED=1

RUN useradd --create-home redhaven && mkdir -p /app/reports && chown -R redhaven /app
USER redhaven

ENTRYPOINT ["python", "-m", "redhaven"]
CMD ["agents"]
