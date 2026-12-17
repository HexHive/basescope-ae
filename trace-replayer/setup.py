from setuptools import setup, find_packages

_ = setup(
    name="uelearner",
    version="0.1.0",
    description="Learning Backend for UEs",
    author="Some author",
    author_email="none@none.com",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    include_package_data=True,
    install_requires=[
        "setuptools>=70",
        "scapy>=2.6.1",
        "pycryptodome>=3.21.0",
        "pycrate>=0.7.7",
        "PyYAML>=6.0.2",
        # "CryptoMobile>=0.3",
    ],
    python_requires=">=3.12",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
)
