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
import watchtower  # CloudWatch logging
import datetime

# Configure CloudWatch Logging
cloudwatch_log_group = "DeAnonymizationLogs"  # Log group name
log_stream_name = f"deanonymize-{datetime.datetime.utcnow().strftime('%Y%m%d-%H%M%S')}"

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

# Load environment variables
load_dotenv()
bucket_name = os.getenv('S3_BUCKET_NAME', 'default-bucket')
region_name = os.getenv('AWS_REGION', 'us-west-2')
s3_client = boto3.client('s3', region_name=region_name)

# Load RSA private key
try:
    with open("keys/private_key.pem", "rb") as key_file:
        rsa_private_key = serialization.load_pem_private_key(
            key_file.read(),
            password=b"password"  # Replace with your private key password
        )
    logging.info("RSA private key loaded successfully.")
except FileNotFoundError:
    logging.error("keys/private_key.pem is missing. Ensure the file is present in the 'keys/' directory.")
    raise
except Exception as e:
    logging.error(f"Error loading RSA private key: {e}")
    raise

# Ensure the presence of data_signature.txt locally
if not os.path.exists("signatures/data_signature.txt"):
    logging.error("'signatures/data_signature.txt' is missing locally. Cannot proceed with validation.")
    raise FileNotFoundError("'data_signature.txt' is required locally but was not found.")

logging.info("'data_signature.txt' found locally. Proceeding with validation...")

# Download encrypted data and keys from S3
s3_client.download_file(bucket_name, "anonymized_data.csv", "data/anonymized_data.csv")
s3_client.download_file(bucket_name, "encrypted_symmetric_key.bin", "keys/encrypted_symmetric_key.bin")
s3_client.download_file(bucket_name, "field_level_key.bin", "keys/field_level_key.bin")

# Verify data signature
def verify_signature(file_path, signature_path):
    try:
        with open(file_path, "rb") as file:
            file_content = file.read()

        with open(signature_path, "r") as sig_file:
            expected_signature = sig_file.read()

        # Generate the actual signature
        actual_signature = hmac.new(b'secret-signature-key', file_content, sha256).hexdigest()

        if actual_signature != expected_signature:
            logging.error("Data signature mismatch! The file may have been tampered with.")
            raise ValueError("Data integrity check failed.")
        
        logging.info("Data signature verified successfully.")
    except Exception as e:
        logging.error(f"Error during signature verification: {e}")
        raise

# Validate the downloaded files
verify_signature("data/anonymized_data.csv", "signatures/data_signature.txt")

# Load field-level symmetric key
with open("keys/field_level_key.bin", "rb") as key_file:
    field_level_key = key_file.read()

fernet_field = Fernet(field_level_key)

# Decrypt main symmetric key
with open("keys/encrypted_symmetric_key.bin", "rb") as key_file:
    encrypted_key = key_file.read()

main_symmetric_key = rsa_private_key.decrypt(
    encrypted_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
fernet_main = Fernet(main_symmetric_key)

# Decrypt and restore data
def deanonymize_file():
    logging.info("Starting the de-anonymization process.")
    try:
        # Decrypt the full dataset
        with open("data/anonymized_data.csv", "rb") as file:
            full_data_decrypted = fernet_main.decrypt(file.read())

        # Save the intermediate data
        with open("data/intermediate_encrypted_data.csv", "wb") as temp_file:
            temp_file.write(full_data_decrypted)

        # Decrypt field-level data
        with open("data/intermediate_encrypted_data.csv", mode='r') as file:
            reader = csv.DictReader(file)
            deanonymized_data = []
            for row in reader:
                row['SSN'] = fernet_field.decrypt(row['SSN'].encode()).decode()
                row['Credit Card Number'] = fernet_field.decrypt(row['Credit Card Number'].encode()).decode()
                deanonymized_data.append(row)

        # Save the de-anonymized data
        with open("data/deanonymized_data.csv", "w") as file:
            writer = csv.DictWriter(file, fieldnames=deanonymized_data[0].keys())
            writer.writeheader()
            writer.writerows(deanonymized_data)

        logging.info("De-anonymized data saved as 'data/deanonymized_data.csv'.")
    except Exception as e:
        logging.error(f"Error during de-anonymization: {e}")

# Execute the de-anonymization process
deanonymize_file()
