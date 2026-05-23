from setuptools import find_packages, setup


setup(
    name="liteipam",
    version="0.1.0",
    description="Lightweight IP address manager for automation workflows.",
    long_description=open("README.md", encoding="utf-8").read(),
    long_description_content_type="text/markdown",
    author="LiteIPAM maintainers",
    license="MIT",
    python_requires=">=3.10",
    package_dir={"": "src"},
    packages=find_packages("src"),
    include_package_data=True,
    entry_points={
        "console_scripts": [
            "liteipam=liteipam.cli:main",
        ],
    },
)

