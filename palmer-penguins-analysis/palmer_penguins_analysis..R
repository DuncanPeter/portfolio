
# PALMER PENGUINS DATA ANALYSIS
# Author: Duncan Peter

# Load required package
library(palmerpenguins)

# Load dataset
data("penguins")

# Explore the dataset
head(penguins)
str(penguins)
dim(penguins)
summary(penguins)

# Check missing values
colSums(is.na(penguins))

# Overall body mass statistics
mean(penguins$body_mass, na.rm = TRUE)
median(penguins$body_mass, na.rm = TRUE)

# Mean body mass by species
aggregate(body_mass ~ species,
          data = penguins,
          FUN = mean,
          na.rm = TRUE)

# Standard deviation by species
aggregate(body_mass ~ species,
          data = penguins,
          FUN = sd,
          na.rm = TRUE)

# Visualize body mass by species
boxplot(body_mass ~ species,
        data = penguins,
        main = "Penguin Body Mass by Species",
        xlab = "Species",
        ylab = "Body Mass (g)",
        col = "lightblue")

# Compare flipper length by species
boxplot(flipper_len ~ species,
        data = penguins,
        main = "Flipper Length by Species",
        xlab = "Species",
        ylab = "Flipper Length (mm)",
        col = "lightgreen")
