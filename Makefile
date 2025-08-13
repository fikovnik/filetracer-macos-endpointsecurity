CXX = clang++
CXXFLAGS = -std=c++17 -Wall -Wextra -O0 -g
LDFLAGS = -lEndpointSecurity -lbsm
TARGET = filetracer
SOURCE = filetracer.cpp

.PHONY: all clean sign

all: $(TARGET) sign

$(TARGET): $(SOURCE)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $(TARGET) $(SOURCE)

sign: $(TARGET)
	codesign --force --sign - --entitlements filetracer.entitlements $(TARGET)

clean:
	rm -f $(TARGET)
