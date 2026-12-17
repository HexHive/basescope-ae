import logging

# Configure the logger
logger = logging.getLogger("uelearner_logger")
logger.setLevel(logging.ERROR)

# Create console handler and file handler
console_handler = logging.StreamHandler()

# Set the format for both handlers
formatter = logging.Formatter("%(levelname)s - %(message)s")
console_handler.setFormatter(formatter)

# Add handlers to the logger
logger.addHandler(console_handler)
