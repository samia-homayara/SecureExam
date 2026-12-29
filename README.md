# SecureExam – Secure Examination Paper Management System

## Project Overview
SecureExam is a Flask-based web application that protects examination papers using cryptographic techniques.

## Technologies
- Python 3.14.3
- Flask
- SQLite
- PyCryptodome
- HTML, CSS and Bootstrap

## Main Features
- User registration and login
- Teacher dashboard and paper upload
- AES encryption
- RSA key protection and CRT decryption
- SHA-256 integrity checking
- ElGamal digital signature verification
- Exam Controller dashboard
- Attacker Dashboard with a separate 48-bit RSA demonstration

## Windows Setup

1. Extract the ZIP file.
2. Open the extracted project folder in VS Code.
3. Open the VS Code terminal.
4. Create a virtual environment:

   `py -m venv .venv`

5. Activate the environment:

   `.\.venv\Scripts\Activate.ps1`

6. Install dependencies:

   `python -m pip install -r requirements.txt`

7. Run the application:

   `python app.py`

8. Open your browser and visit:

   `http://127.0.0.1:5000`

## Notes
This project was developed for educational purposes as part of a Cryptography Lab course.