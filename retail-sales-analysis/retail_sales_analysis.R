
# ==========================================
# RETAIL SALES DATA ANALYSIS
# Author: Duncan Peter
# Tool: R / RStudio
# ==========================================

# 1. Load required packages
library(ggplot2)

# 2. Load dataset
retail <- read.csv("retail_sales_dataset.csv")

# 3. Inspect dataset
head(retail)
str(retail)
summary(retail)

# 4. Check data quality
sum(duplicated(retail))
colSums(is.na(retail))

# 5. Customer gender analysis
table(retail$Gender)

aggregate(Total.Amount ~ Gender,
          data = retail,
          FUN = mean)

# 6. Product category analysis
aggregate(Total.Amount ~ Product.Category,
          data = retail,
          FUN = mean)

# 7. Age and spending analysis
cor(retail$Age, retail$Total.Amount,
    use = "complete.obs")

# 8. Hypothesis testing
t.test(Total.Amount ~ Gender,
       data = retail)

# 9. ANOVA
category_model <- aov(Total.Amount ~ Product.Category,
                      data = retail)

summary(category_model)

# 10. Regression analysis
model <- lm(Total.Amount ~ Age + Quantity,
            data = retail)

summary(model)

# 11. Price and transaction amount
price_model <- lm(Total.Amount ~ Price.per.Unit,
                  data = retail)

summary(price_model)

# 12. Visualisation
ggplot(retail, aes(x = Gender, y = Total.Amount)) +
  geom_boxplot() +
  labs(title = "Retail Spending by Gender",
       x = "Gender",
       y = "Total Amount")

ggplot(retail, aes(x = Age, y = Total.Amount)) +
  geom_point() +
  geom_smooth(method = "lm") +
  labs(title = "Age and Retail Spending",
       x = "Age",
       y = "Total Amount")
