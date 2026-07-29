import pandas as pd

# Load original Kaggle dataset
input_file = "PhiUSIIL_Phishing_URL_Dataset.csv"
output_file = "dataset.csv"

df = pd.read_csv(input_file)

# 🔴 IMPORTANT: column names check
# URL column usually "URL"
# Label column usually "Result" or "Label"

print("Columns:", df.columns)

# Select required columns
df_clean = df[["URL", df.columns[-1]]]   # URL + last column (label)

# Rename columns
df_clean.columns = ["url", "label"]

# Save clean dataset
df_clean.to_csv(output_file, index=False)

print("✅ dataset.csv created successfully")
print(df_clean.head())
