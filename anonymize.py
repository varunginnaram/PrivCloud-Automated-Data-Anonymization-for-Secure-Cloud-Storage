import csv
import hmac
from hashlib import sha256
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes
from dotenv import load_dotenv
import os
import logging
import boto3
import zipfile
import watchtower  # CloudWatch logging
import datetime

# Configure CloudWatch Logging
cloudwatch_log_group = "AnonymizationLogs"  # Log group name
log_stream_name = f"anonymize-{datetime.datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logging.getLogger().addHandler(
    watchtower.CloudWatchLogHandler(
        log_group=cloudwatch_log_group,
        stream_name=log_stream_name,
        use_queues=False,  # Ensure logs are sent immediately
        boto3_client=boto3.client("logs", region_name="us-east-1")
    )
)

# Create necessary directories
os.makedirs("keys", exist_ok=True)
os.makedirs("data", exist_ok=True)
os.makedirs("signatures", exist_ok=True)

# Load environment variables
load_dotenv()
bucket_name = os.getenv('S3_BUCKET_NAME', 'default-bucket')
region_name = os.getenv('AWS_REGION', 'us-east-1')
s3_client = boto3.client('s3', region_name=region_name)

# Step 1: Generate symmetric keys
main_symmetric_key = Fernet.generate_key()
fernet_main = Fernet(main_symmetric_key)

field_level_key = Fernet.generate_key()
fernet_field = Fernet(field_level_key)

# Load RSA public key
with open("keys/public_key.pem", "rb") as key_file:
    rsa_public_key = serialization.load_pem_public_key(key_file.read())

# Encrypt the main symmetric key with the RSA public key
encrypted_symmetric_key = rsa_public_key.encrypt(
    main_symmetric_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# Save encrypted keys locally
with open("keys/encrypted_symmetric_key.bin", "wb") as key_file:
    key_file.write(encrypted_symmetric_key)

with open("keys/field_level_key.bin", "wb") as key_file:
    key_file.write(field_level_key)

logging.info("Keys saved in 'keys/' directory.")

# Step 2: Field-level and full data encryption
def anonymize_file(input_file):
    logging.info("Starting the anonymization process.")
    anonymized_data = []
    try:
        # Read and encrypt sensitive fields
        with open(input_file, mode='r') as file:
            reader = csv.DictReader(file)
            for row in reader:
                row['SSN'] = fernet_field.encrypt(row['SSN'].encode()).decode()
                row['Credit Card Number'] = fernet_field.encrypt(row['Credit Card Number'].encode()).decode()
                anonymized_data.append(row)

        # Save intermediate encrypted data to a temporary CSV
        with open("data/intermediate_encrypted_data.csv", "w") as temp_file:
            writer = csv.DictWriter(temp_file, fieldnames=anonymized_data[0].keys())
            writer.writeheader()
            writer.writerows(anonymized_data)

        # Read the entire intermediate file and encrypt it with the main symmetric key
        with open("data/intermediate_encrypted_data.csv", "rb") as temp_file:
            full_data_encrypted = fernet_main.encrypt(temp_file.read())

        # Save fully encrypted data
        with open("data/anonymized_data.csv", "wb") as encrypted_file:
            encrypted_file.write(full_data_encrypted)

        logging.info("Data fully encrypted and saved in 'data/' directory.")

        # Step 3: Generate digital signature
        signature = hmac.new(b'secret-signature-key', full_data_encrypted, sha256).hexdigest()
        with open("signatures/data_signature.txt", "w") as sig_file:
            sig_file.write(signature)

        logging.info("Digital signature created and saved in 'signatures/' directory.")

        # Step 4: Compress private-key.pem and data_signature.txt into a ZIP file
        zip_filename = "Send_to_Client_Privately.zip"
        with zipfile.ZipFile(zip_filename, "w") as zip_file:
            zip_file.write("keys/private_key.pem", arcname="private-key.pem")
            zip_file.write("signatures/data_signature.txt", arcname="data_signature.txt")

        logging.info(f"Compressed private key and signature into ZIP file: {zip_filename}.")

        # Step 5: Upload encrypted data and keys to S3 (excluding the ZIP file)
        s3_client.upload_file("data/anonymized_data.csv", bucket_name, "anonymized_data.csv")
        s3_client.upload_file("keys/encrypted_symmetric_key.bin", bucket_name, "encrypted_symmetric_key.bin")
        s3_client.upload_file("keys/field_level_key.bin", bucket_name, "field_level_key.bin")
        logging.info(f"Encrypted data and keys uploaded to S3 bucket: {bucket_name}.")

    except Exception as e:
        logging.error(f"Error during anonymization: {e}")

# Call the function
anonymize_file("raw_data.csv")
