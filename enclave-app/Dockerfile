FROM amazonlinux:2

# Install required packages
RUN yum update -y && \
    yum install -y python3 python3-pip && \
    yum clean all

# Set working directory
WORKDIR /app

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip3 install --no-cache-dir -r requirements.txt

# Copy application files
COPY enclave_main.py .
COPY vsock_utils.py .

# Set proper permissions
RUN chmod 755 /app/enclave_main.py /app/vsock_utils.py

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

# Expose the VSOCK port (documentation only)
EXPOSE 5000

# Run the enclave application
CMD ["python3", "-u", "/app/enclave_main.py"]
