# Contributing to AWS Compliance Collector

Thank you for your interest in contributing to the AWS Compliance Collector! This document provides guidelines for contributing to the project.

## 🚀 Getting Started

### Prerequisites
- Python 3.7+
- AWS CLI configured
- PostgreSQL database
- Git

### Development Setup
```bash
# Fork and clone the repository
git clone https://github.com/yourusername/aws-compliance-collector.git
cd aws-compliance-collector

# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
pip install -r dev-requirements.txt

# Set up pre-commit hooks
pre-commit install
```

## 📝 How to Contribute

### 1. Reporting Issues
- Use the GitHub issue tracker
- Provide detailed reproduction steps
- Include system information and logs
- Check existing issues before creating new ones

### 2. Suggesting Features
- Use the GitHub issue tracker with "enhancement" label
- Describe the use case and expected behavior
- Consider backward compatibility

### 3. Code Contributions

#### Pull Request Process
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Make your changes
4. Add tests if applicable
5. Run tests: `make test`
6. Commit changes: `git commit -m 'Add amazing feature'`
7. Push to branch: `git push origin feature/amazing-feature`
8. Open a Pull Request

#### Code Style
- Follow PEP 8 for Python code
- Use type hints where appropriate
- Add docstrings for functions and classes
- Keep functions small and focused
- Use meaningful variable names

#### Testing
- Add unit tests for new functionality
- Ensure all tests pass: `make test`
- Test with different AWS account configurations
- Verify ML integration works correctly

## 🏗️ Project Structure

```
aws-compliance-collector/
├── aws_live/                    # Main compliance collector
│   ├── collectors/              # AWS service collectors
│   ├── storage/                 # Evidence storage
│   ├── evaluator/              # Control evaluation
│   └── registry_final.yaml     # Control definitions
├── tests/                       # Test files
├── docs/                        # Documentation
└── scripts/                     # Utility scripts
```

## 🔧 Development Guidelines

### Adding New Collectors
1. Create collector in `aws_live/collectors/`
2. Follow existing patterns
3. Add proper error handling
4. Include unit tests
5. Update documentation

### Adding New Controls
1. Add control definition to `registry_final.yaml`
2. Create evaluation logic in `aws_live/evaluator/`
3. Add tests for the control
4. Update documentation

### ML Integration
- Test with different ML backend configurations
- Ensure proper error handling
- Add monitoring and logging
- Document API requirements

## 📋 Code Review Process

### For Contributors
- Ensure all tests pass
- Follow coding standards
- Add appropriate documentation
- Respond to review feedback

### For Reviewers
- Check code quality and style
- Verify tests are adequate
- Ensure documentation is updated
- Test functionality if possible

## 🐛 Bug Reports

When reporting bugs, please include:
- Python version
- Operating system
- AWS CLI version
- Steps to reproduce
- Expected vs actual behavior
- Relevant logs

## 💡 Feature Requests

When requesting features, please include:
- Use case description
- Expected behavior
- Potential implementation approach
- Backward compatibility considerations

## 📚 Documentation

- Update README.md for significant changes
- Add docstrings for new functions
- Update API documentation
- Include examples where helpful

## 🤝 Community Guidelines

- Be respectful and inclusive
- Help others learn and grow
- Provide constructive feedback
- Follow the code of conduct

## 📞 Getting Help

- Check existing issues and discussions
- Join our community discussions
- Contact maintainers for urgent issues

Thank you for contributing to AWS Compliance Collector! 🎉
